;;; quicksand-seatbelt.el --- The sandbox-exec backend of quicksand  -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Tristan Ravitch

;; This file is not part of GNU Emacs.

;; This program is free software; you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.

;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.

;; You should have received a copy of the GNU General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; Confines programs on macOS with sandbox-exec, which applies rules of
;; Seatbelt, the sandbox of macOS, written from the profile.  Unlike
;; bubblewrap, it cannot hide that files exist, limit memory, or nest
;; sandboxes; `quicksand--seatbelt-support' says what else differs.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'quicksand-policy)

(defconst quicksand--seatbelt-libraries
  ;; Of the system, Homebrew, MacPorts and Nix.  The LibreSSL of
  ;; Security.framework reads /etc/ssl/openssl.cnf when it is loaded,
  ;; and ends the program if it cannot; rustup is one that links it.
  '("/usr/lib" "/usr/share" "/System/Library" "/usr/local"
    "/opt/homebrew" "/opt/local" "/nix/store"
    "/private/var/db/timezone" "/private/etc/ssl")
  "The system's libraries.")

(defconst quicksand--seatbelt-system
  '("/usr" "/bin" "/sbin" "/Library/Developer"
    "/Applications/Xcode.app" "/Library/Java" "/private/etc/passwd"
    "/private/etc/localtime")
  "What `system' has in addition to the libraries.")

;; The language of its profiles is not documented.  The rules here are
;; based on those of Chromium (sandbox/policy/mac/) and OpenAI Codex
;; (codex-rs/sandboxing/src/).

(defconst quicksand--seatbelt-services
  '((general "com.apple.system.opendirectoryd.libinfo"
             "com.apple.system.opendirectoryd.membership"
             "com.apple.system.notification_center" "com.apple.bsd.dirhelper"
             "com.apple.logd" "com.apple.system.logger"
             "com.apple.PowerManagement.control"
             ;; To watch files.
             "com.apple.FSEvents")
    ;; Certificates, names and the configuration of the network.
    (network "com.apple.SecurityServer" "com.apple.networkd"
             "com.apple.ocspd" "com.apple.trustd.agent"
             "com.apple.SystemConfiguration.DNSConfiguration"
             "com.apple.SystemConfiguration.configd"))
  "Names of the services of macOS that sandboxed programs can use.")

(defun quicksand--seatbelt-lookup (name)
  "Return the rule to use `quicksand--seatbelt-services' of NAME."
  (format "(allow mach-lookup %s)"
          (mapconcat (lambda (service) (format "(global-name %S)" service))
                     (alist-get name quicksand--seatbelt-services)
                     " ")))

(defun quicksand--seatbelt-network (access &optional socket)
  "Return the rules, a list, for ACCESS to the network.
SOCKET is the file name of the socket for the access `relay'."
  (cons
   "(deny network*)"
   (append
    (pcase access
      ('loopback
       '("(allow network-bind network-inbound (local ip \"localhost:*\"))"
         "(allow network-outbound (remote ip \"localhost:*\"))"))
      ('outbound '("(allow network-outbound (remote tcp) (remote udp))"))
      ('full '("(allow network*)"))
      ('relay (and socket
                   ;; Rules apply to names without symbolic links.
                   (list (format "(allow network-outbound (literal %S))"
                                 (substring-no-properties
                                  (file-truename socket)))))))
    (when (memq access '(outbound full))
      `("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
        "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))"
        ,(quicksand--seatbelt-lookup 'network))))))

(defun quicksand--seatbelt-paths (paths)
  "Return the filters, a string, for the PATHS that exist."
  (mapconcat (lambda (path)
               ;; Rules apply to names without symbolic links.
               (let ((name (file-truename path)))
                 (format "(%s %S)"
                         (if (file-directory-p name) "subpath" "literal")
                         (substring-no-properties name))))
             (cl-remove-if-not #'file-exists-p paths) " "))

(defun quicksand--seatbelt-profile (profile program)
  "Return the profile for sandbox-exec, a string, to run PROGRAM.
PROFILE is a plist."
  (let* ((writable (quicksand--expand-paths
                    (plist-get profile :write) 'sandbox-exec))
         (readable (cl-set-difference
                    (quicksand--expand-paths
                     (append (plist-get profile :read)
                             (quicksand--network-paths profile))
                     'sandbox-exec)
                    writable :test #'equal))
         (write (quicksand--seatbelt-paths writable))
         (read (quicksand--seatbelt-paths readable))
         ;; In writable directories, but only to be read.
         (protected (quicksand--seatbelt-paths
                     (cl-remove-if-not
                      (lambda (path)
                        (cl-some (lambda (directory)
                                   (file-in-directory-p path directory))
                                 writable))
                      readable))))
    (string-join
     `("(version 1)" "(deny default)"
       ;; What any program needs to start.
       "(import \"system.sb\")"
       ,@(quicksand--seatbelt-network (plist-get profile :network)
                                      (plist-get profile :socket))
       "(allow sysctl-read)"
       ;; Names and attributes, but not contents: finding the name of a
       ;; file without symbolic links needs this.
       "(allow file-read-metadata)"
       ,(format "(allow file-read* (literal \"/\") %s)" read)
       ;; Without filters, a rule would apply to all files.
       ,@(unless (string-empty-p write)
           (list (format "(allow file-read* file-write* %s)" write)))
       ;; The last rule that applies counts.
       ,@(unless (string-empty-p protected)
           (list (format "(deny file-write* %s)" protected)))
       ,(cond
         ((quicksand--can-p profile 'subprocesses)
          "(allow process-exec process-fork)")
         ;; As with bubblewrap, running another program in the process
         ;; is not creating one: wrappers, such as scripts of Homebrew,
         ;; do it.
         ((eq (plist-get profile :base) 'general) "(allow process-exec)")
         (t (format "(allow process-exec (literal %S))"
                    (substring-no-properties (file-truename program)))))
       ,@(when (quicksand--can-p profile 'debug)
           '("(allow mach-priv-task-port (target same-sandbox))"))
       ,@(when (eq (plist-get profile :base) 'general)
           `("(allow signal process-info* (target same-sandbox))"
             "(allow ipc-posix-sem)" "(allow ipc-posix-shm)"
             ;; Java finds the kind of processor by this.
             "(allow sysctl-write (sysctl-name \"kern.grade_cputype\"))"
             ,(quicksand--seatbelt-lookup 'general)))
       ,@(plist-get (plist-get profile :seatbelt) :rules)
       "")
     "\n")))

(defvar quicksand--shim-directory "/usr/bin/"
  "Where the shims of Xcode's programs are.")

(defvar quicksand--shims (make-hash-table :test #'equal)
  "The programs that shims run, by the shims' file names.")

(defun quicksand--unshim (program)
  "Return the program that PROGRAM runs if it is a shim of Xcode's.
Otherwise, return PROGRAM.  Programs such as /usr/bin/clangd only run
the one of the developer tools chosen, which a sandbox would have to let
them start; this runs that directly, as `xcrun --find' says."
  (if (not (equal (file-name-directory (file-truename program))
                  quicksand--shim-directory))
      program
    (with-memoization (gethash program quicksand--shims)
      (or (when-let* ((xcrun (executable-find "xcrun")))
            (with-temp-buffer
              (let ((default-directory "/"))
                (when (eql 0 (call-process xcrun nil '(t nil) nil "--find"
                                           (file-name-nondirectory program)))
                  (let ((found (string-trim (buffer-string))))
                    (and (file-name-absolute-p found)
                         (file-executable-p found)
                         (not (equal (file-truename found)
                                     (file-truename program)))
                         found))))))
          program))))

(defvar quicksand--sdk nil
  "The SDK of macOS that `xcrun' chooses, or `none', once known.")

(defun quicksand--sdk-environment (environment)
  "Return ENVIRONMENT with SDKROOT, as a shim of Xcode's would set it.
Compilers and clangd run xcrun to find the SDK otherwise, which they
cannot without subprocesses.  Leave a value in ENVIRONMENT alone."
  (unless quicksand--sdk
    (setq quicksand--sdk
          (or (when-let* ((xcrun (executable-find "xcrun")))
                (with-temp-buffer
                  (let ((default-directory "/"))
                    (when (eql 0 (call-process xcrun nil '(t nil) nil
                                               "--show-sdk-path"))
                      (let ((sdk (string-trim (buffer-string))))
                        (and (file-name-absolute-p sdk)
                             (file-directory-p sdk)
                             sdk))))))
              'none)))
  (if (or (eq quicksand--sdk 'none)
          (cl-some (lambda (v) (string-prefix-p "SDKROOT=" v)) environment))
      environment
    (cons (concat "SDKROOT=" quicksand--sdk) environment)))

(defun quicksand--mirror (home paths)
  "Make the PATHS in the home directory appear in HOME, the private one.
HOME gets symbolic links to them, by the same names relative to it as
relative to the home directory, so that programs looking there find
them.  This is what bubblewrap does by mounting HOME at the home
directory.  The links give no access: the rules of sandbox-exec apply to
the files that they lead to.

Return the links, and the directories in HOME leading to them, which the
sandbox must protect: the program can write in HOME, and could make
Emacs create links elsewhere, or replace them."
  (let ((real (directory-file-name (expand-file-name "~")))
        (mirrored nil)
        (protected nil))
    (dolist (path (sort (copy-sequence paths) :key #'length))
      (when (and (file-exists-p path)
                 (quicksand--within-p path (list real))
                 (not (equal path real))
                 ;; Not HOME, nor what holds it or is in it.
                 (not (quicksand--within-p home (list path)))
                 (not (quicksand--within-p path (list home)))
                 ;; It is there with what holds it.
                 (not (quicksand--within-p path mirrored)))
        (let* ((names (split-string (file-relative-name path real) "/" t))
               (directory home)
               (link nil))
          (when (catch 'refused
                  (dolist (name (butlast names))
                    (setq directory (expand-file-name name directory))
                    (unless (or (file-symlink-p directory)
                                (file-exists-p directory))
                      (ignore-errors (make-directory directory)))
                    ;; What the program made there is not to be trusted.
                    (when (or (file-symlink-p directory)
                              (not (file-directory-p directory)))
                      (throw 'refused nil))
                    (push directory protected))
                  t)
            (setq link (expand-file-name (car (last names)) directory))
            (unless (equal (file-symlink-p link) path)
              ;; What is there, the program made: keep it, but aside.
              (when (or (file-symlink-p link) (file-exists-p link))
                (rename-file link (make-temp-name (concat link ".shadowed-"))))
              (make-symbolic-link path link)
              ;; Directories may have been replaced by links meanwhile.
              (unless (equal (file-truename directory) directory)
                (delete-file link)
                (error "Not mirroring %s in %s, which was changed" path home)))
            (push link protected)
            (push path mirrored)))))
    (delete-dups (nreverse protected))))

(defun quicksand--java-options (environment home)
  "Return ENVIRONMENT, with Java told that its home directory is HOME.
Java finds it in the user database, not in HOME."
  (let* ((variable (cl-find-if (lambda (v) (string-prefix-p "JDK_JAVA_OPTIONS=" v))
                               environment))
         ;; Options there are separated by spaces, but can be quoted.
         (mark (cond ((not (string-search "\"" home)) "\"")
                     ((not (string-search "'" home)) "'"))))
    (if (not mark)
        environment
      (cons (concat (or variable "JDK_JAVA_OPTIONS=")
                    (and variable " ")
                    "-Duser.home=" mark home mark)
            (delete variable (copy-sequence environment))))))

(defun quicksand--seatbelt (profile command directory home)
  "Return how to run COMMAND in DIRECTORY with sandbox-exec.
PROFILE is a plist, and HOME its private home directory or nil.  The
value is that of `quicksand-wrap'."
  (let* ((sandbox-exec (quicksand--program
                        "sandbox-exec" "it should come with macOS, in /usr/bin"))
         (found (or (executable-find (car command))
                    (error "Program `%s' not found" (car command))))
         (program (quicksand--unshim found))
         (tmp (and (plist-get profile :tmp)
                   (let ((temporary-file-directory
                          (quicksand-session-directory)))
                     (make-temp-file "tmp-" t))))
         (protected (and home
                         (quicksand--mirror
                          home (quicksand--expand-paths
                                (append (plist-get profile :read)
                                        (plist-get profile :write))
                                'sandbox-exec))))
         (environment
          (apply #'quicksand--environment profile home
                 (append (and home (list (concat "HOME=" home)))
                         (and tmp (list (concat "TMPDIR=" tmp "/")))))))
    (cons
     ;; As with bubblewrap, by default in /: the current directory may be
     ;; one that cannot be read, and Emacs, for one, does not start then.
     `(,(quicksand--program "sh" "it is needed to run programs")
       "-c" "cd \"$0\" && exec \"$@\"" ,(or directory "/")
       ,sandbox-exec "-p"
       ,(quicksand--seatbelt-profile
         (quicksand--merge
          profile
          (list :write (list home tmp)
                :seatbelt
                (list :rules
                      (and protected
                           (list (format "(deny file-write* %s)"
                                         (mapconcat
                                          (lambda (path)
                                            (format "(literal %S)"
                                                    (substring-no-properties path)))
                                          protected " ")))))))
         program)
       ,program ,@(cdr command))
     (let ((environment (if (equal program found)
                            environment
                          (quicksand--sdk-environment environment))))
       (if home
           (quicksand--java-options environment home)
         environment)))))

(defun quicksand--seatbelt-support (profile)
  "Return how sandbox-exec fares with the settings of PROFILE, a plist.
See `quicksand--support'."
  (let ((network (plist-get profile :network))
        (memory (plist-get profile :memory)))
    (cl-flet ((capability (name granted denied)
                (cons name (if (quicksand--can-p profile name)
                               granted
                             denied))))
             `((hidden-files unenforced
                             "names and attributes of all files can be seen")
               (network ,@(if (eq network 'loopback)
                              '(unenforced "it can connect to other programs on this machine")
                            '(ok)))
               (subprocesses ok)
               ,(capability 'jit '(ok) '(unenforced "macOS does not prevent it"))
               ,(capability 'debug '(limited "macOS restricts debugging further")
                            '(ok))
               ,(capability 'nested-sandbox
                            '(unavailable "sandboxes of macOS cannot be nested")
                            '(ok))
               (home ,@(if (plist-get profile :home)
                           '(limited "programs that find it in the user database, not in HOME, do not use it; Java is told about it")
                         '(ok)))
               (tmp ,@(if (plist-get profile :tmp)
                          '(limited "programs that ignore TMPDIR do not use it")
                        '(ok)))
               (memory ,@(if memory
                             '(unenforced "macOS has no such limit")
                           '(ok)))))))

(quicksand-define-backend 'sandbox-exec
                          :wrap #'quicksand--seatbelt
                          :support #'quicksand--seatbelt-support
                          :libraries quicksand--seatbelt-libraries
                          :system quicksand--seatbelt-system)

(provide 'quicksand-seatbelt)
;;; quicksand-seatbelt.el ends here
