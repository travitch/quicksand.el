;;; quicksand-bwrap.el --- The bubblewrap backend of quicksand  -*- lexical-binding: t; -*-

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

;; Confines programs on Linux with bubblewrap: each runs in namespaces
;; of its own, sees only the files that its profile names, and has its
;; system calls filtered by seccomp, with filters compiled by
;; quicksand-seccomp.el.  prlimit, if installed, limits its memory.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'quicksand-policy)
(require 'quicksand-seccomp)

(defconst quicksand--bwrap-libraries
  '("/usr/lib" "/usr/lib32" "/usr/lib64" "/lib" "/lib32" "/lib64"
    "/usr/local/lib" "/usr/local/lib64" "/etc/ld.so.cache"
    "/nix/store" "/gnu/store")
  "The system's libraries.")

(defconst quicksand--bwrap-system
  '("/usr" "/bin" "/sbin" "/etc/alternatives" "/etc/java"
    "/etc/passwd" "/etc/group" "/etc/localtime"
    ;; Software not from the distribution, and NixOS.
    "/opt" "/home/linuxbrew/.linuxbrew" "/run/current-system")
  "What `system' has in addition to the libraries.")

(defun quicksand--bwrap-emacs-paths ()
  "Return the files of Emacs's program that a sandboxed Emacs needs."
  ;; Not the directory: it may be that of all programs.
  (list (quicksand--emacs)
        (alist-get 'dump-file-name (pdumper-stats))))

(defconst quicksand--bwrap-bases
  '((minimal
     ;; No sockets, processes, writable files or generated code.  Threads
     ;; are there because GLib ends Emacs if it cannot create its own.
     :system-calls (deny-except start basic memory information read-files
                                descriptors threads))
    (general
     :system-calls (allow-except kernel keyring mount namespaces tracing debug
                                 io-uring numa terminal-input rare-sockets
                                 processes writable-code)
     ;; Bubblewrap needs it to run the program.
     :allow ((execve))
     :options ("--proc" "/proc")))
  "What the bases of profiles are for bubblewrap: (BASE . PLIST).
The properties are those of :bwrap in profiles.")

(defconst quicksand--bwrap-capabilities
  '((subprocesses processes signals)
    (jit writable-code)
    (debug debug)
    (nested-sandbox namespaces mount))
  "The groups of system calls that each capability needs.")

(defun quicksand--bwrap-settings (profile)
  "Return the settings for bubblewrap of PROFILE, a plist.
They are a plist like :bwrap in profiles."
  (let ((properties (alist-get :bwrap quicksand--nested))
        (needed (append
                 (pcase (plist-get profile :network)
                   ('nil nil)
                   ('relay '(unix-client))
                   (_ '(sockets)))
                 (cl-loop for capability in (plist-get profile :capabilities)
                          append (alist-get
                                  capability
                                  quicksand--bwrap-capabilities)))))
    (quicksand--merge
     (quicksand--merge
      (alist-get (plist-get profile :base) quicksand--bwrap-bases)
      (list :allow needed) properties)
     (plist-get profile :bwrap) properties)))

(defun quicksand--filter-file (filter)
  "Return the name of a file with FILTER, a unibyte string."
  (let ((file (expand-file-name (concat "filter-" (secure-hash 'sha256 filter))
                                (quicksand-session-directory)))
        (coding-system-for-write 'binary))
    (unless (file-exists-p file)
      (write-region filter nil file nil 'silent))
    file))

(defun quicksand--filtered-p (profile)
  "Return non-nil if system calls are filtered for PROFILE, a plist."
  (and (quicksand-seccomp-architecture)
       (not (eq 'unfiltered (plist-get (quicksand--bwrap-settings profile)
                                       :system-calls)))))

(defvar quicksand--disable-userns (make-hash-table :test #'equal)
  "Whether programs bwrap, by file name, support --disable-userns.")

(defun quicksand--disable-userns-p (bwrap)
  "Return non-nil if the program BWRAP supports --disable-userns."
  (eq 'yes
      (with-memoization (gethash bwrap quicksand--disable-userns)
        (if (and (zerop (logand #o4000 (or (file-modes bwrap) 0)))
                 (with-temp-buffer
                   (let ((default-directory "/"))
                     (call-process bwrap nil t nil "--help"))
                   (goto-char (point-min))
                   (search-forward "--disable-userns" nil t)))
            'yes
          'no))))

(defun quicksand--bwrap-home (profile home)
  "Return the real home directory, for HOME to be mounted there.
HOME is the private one of PROFILE, a plist; return nil if it is nil."
  (when home
    (let ((real (directory-file-name (expand-file-name "~"))))
      (when (or (equal real "/")
                (member real (quicksand--expand-paths
                              (append (plist-get profile :read)
                                      (plist-get profile :write))
                              'bwrap)))
        (error "A sandbox with its own home directory cannot have %s, too" real))
      real)))

(defun quicksand--within-p (path directories)
  "Return the one of DIRECTORIES that PATH is in by name, or is, or nil."
  (cl-find-if (lambda (directory)
                (or (equal path directory)
                    (string-prefix-p (file-name-as-directory directory) path)))
              directories))

(defun quicksand--bwrap-mounts (read write)
  "Return the options for bubblewrap to have the paths READ and WRITE.
The value is a list of (PATH OPTION SOURCE).

Paths that are symbolic links to something that can be read anyway stay
links.  In particular, /bin is one to /usr/bin on many systems, and
programs that look for their files next to where they are, as GCC does,
would not find them if it were a directory in /."
  (let* ((links (cl-loop
                 for path in read
                 for target = (and (file-symlink-p path) (file-truename path))
                 when (and target
                           (quicksand--within-p
                            target (cl-remove-if #'file-symlink-p read))
                           ;; Changing the link must not be possible.
                           (not (quicksand--within-p path write)))
                 collect (cons path target)))
         (names (mapcar #'car links)))
    (cl-flet ((name (path)
                ;; Bubblewrap cannot create what is in a link before its
                ;; target is there.
                (if-let* ((link (quicksand--within-p path names)))
                    (concat (alist-get link links nil nil #'equal)
                            (substring path (length link)))
                  path)))
             (append
              (cl-loop for (path . target) in links
                       ;; Otherwise, it comes with the directory it is in.
                       unless (quicksand--within-p
                               (directory-file-name (file-name-directory path)) read)
                       collect (list path "--symlink" target))
              (cl-loop for path in read
                       unless (assoc path links)
                       collect (list (name path) "--ro-bind-try" path))
              (cl-loop for path in write
                       collect (list (name path) "--bind-try" path))))))

(defun quicksand--bwrap (profile command directory home)
  "Return how to run COMMAND in DIRECTORY with bubblewrap.
PROFILE is a plist, and HOME its private home directory or nil.  The
value is that of `quicksand-wrap'."
  (let* ((bwrap (quicksand--program
                 "bwrap" "install bubblewrap (the package `bubblewrap' of most distributions)"))
         (prlimit (executable-find "prlimit"))
         (settings (quicksand--bwrap-settings profile))
         (memory (plist-get profile :memory))
         (filter (and (quicksand--filtered-p profile)
                      (quicksand--filter-file
                       (quicksand-seccomp-filter
                        (plist-get settings :system-calls)
                        (plist-get settings :allow)))))
         (real-home (quicksand--bwrap-home profile home))
         (write (quicksand--expand-paths
                 (plist-get profile :write) 'bwrap))
         (read (cl-set-difference
                (quicksand--expand-paths
                 (append (plist-get profile :read)
                         (quicksand--network-paths profile))
                 'bwrap)
                write :test #'equal)))
    (cons
     (append
      ;; Bubblewrap reads the filter from a file descriptor, which
      ;; `make-process' cannot pass.
      (when filter
        (list (quicksand--program "sh" "it is needed to run bubblewrap")
              "-c" "exec \"$@\" 9<\"$0\"" filter))
      (when prlimit
        `(,prlimit ,@(and memory (list (format "--as=%d" memory)))
                   "--core=0" "--"))
      (list bwrap "--unshare-all" "--die-with-parent" "--new-session"
            "--cap-drop" "ALL")
      ;; Otherwise, it has a loopback interface of its own.
      (when (memq (plist-get profile :network) '(outbound full))
        '("--share-net"))
      (when filter '("--seccomp" "9"))
      (when (and (not (quicksand--can-p profile 'nested-sandbox))
                 (quicksand--disable-userns-p bwrap))
        '("--unshare-user" "--disable-userns"))
      '("--dev" "/dev")
      (when (plist-get profile :tmp) '("--tmpfs" "/tmp" "--tmpfs" "/dev/shm"))
      (plist-get settings :options)
      ;; Directories come before what is in them, which would otherwise be
      ;; hidden.
      (cl-loop for (to option from)
               in (sort (append
                         (quicksand--bwrap-mounts read write)
                         ;; By its own name, too, for names of files in
                         ;; it that are valid outside.
                         (and home
                              (list (list real-home "--bind" home)
                                    (list home "--bind" home))))
                        :key #'car)
               append (list option from to))
      (list "--remount-ro" "/dev" "--remount-ro" "/"
            "--chdir" (or directory "/") "--")
      command)
     (apply #'quicksand--environment profile home
            (and home (list (concat "HOME=" real-home)))))))

(defun quicksand--bwrap-support (profile)
  "Return how bubblewrap fares with the settings of PROFILE, a plist.
See `quicksand--support'."
  (let* ((network (plist-get profile :network))
         (memory (plist-get profile :memory))
         (filtered (quicksand--filtered-p profile))
         (bwrap (executable-find "bwrap"))
         (denied (if filtered
                     '(ok)
                   '(unenforced "system calls are not filtered"))))
    (cl-flet ((capability (name granted denied)
                (cons name (if (quicksand--can-p profile name)
                               granted
                             denied))))
             `((hidden-files ok)
               (network ,@(if (eq network 'outbound)
                              '(unenforced "it can accept connections, too")
                            '(ok)))
               ,(capability 'subprocesses '(ok) denied)
               ,(capability 'jit '(ok) denied)
               ,(capability 'debug '(ok) denied)
               ,(capability 'nested-sandbox '(ok)
                            (if (and bwrap (quicksand--disable-userns-p bwrap))
                                '(ok)
                              denied))
               (home ok)
               (tmp ok)
               (memory ,@(if (or (null memory) (executable-find "prlimit"))
                             '(ok)
                           '(unenforced "the program prlimit is not installed")))
               (system-calls
                ,@(cond
                   (filtered '(ok))
                   ((quicksand-seccomp-architecture)
                    '(unenforced "the profile does not filter them"))
                   (t (list 'unenforced (format "there are no filters for %s"
                                                system-configuration)))))))))

(quicksand-define-backend 'bwrap
                          :wrap #'quicksand--bwrap
                          :support #'quicksand--bwrap-support
                          :libraries quicksand--bwrap-libraries
                          :system quicksand--bwrap-system
                          :emacs-paths #'quicksand--bwrap-emacs-paths)

(provide 'quicksand-bwrap)
;;; quicksand-bwrap.el ends here
