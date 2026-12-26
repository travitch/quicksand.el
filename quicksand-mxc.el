;;; quicksand-mxc.el --- A prototype backend of quicksand for Windows  -*- lexical-binding: t; -*-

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

;; PROTOTYPE, NOT YET SUPPORTED.  It was written from the documentation
;; of MXC, and has not been run on Windows.  Do not rely on it to confine
;; anything.  It is never chosen automatically; to try it, set
;; `quicksand-backend' to `mxc'.
;;
;; Confines programs on Windows 11 with Microsoft Execution Containers
;; (MXC, https://github.com/microsoft/mxc), by its program wxc-exec and
;; its backend `processcontainer'.  That gets a policy written from the
;; profile: a file in JSON, by version 1.0.0 of MXC's schema.
;;
;; `quicksand--mxc-support' says what MXC does not enforce.  Notably, it
;; has no settings to prevent creating processes or generating code, or
;; to limit memory, and what Windows lets all app packages read, such as
;; most of its own directory and of Program Files, can always be read.
;;
;; Release builds of MXC for Windows send diagnostic data about each run
;; to Microsoft, which requests cannot turn off; see docs/telemetry.md
;; there.
;;
;; What is known to be missing:
;;
;; - Tests on Windows, of all of this.
;; - The network access `relay'.
;; - Running batch files, which need the quoting of cmd.exe.
;; - Files that arguments name by a drive, such as c:/file, are not found
;;   by the path `program' of profiles; use :read.
;; - Files of the real home directory do not appear in a private one.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'quicksand-policy)

(defconst quicksand--mxc-libraries
  (delq nil (list (getenv "SystemRoot")))
  "The system's libraries.")

(defconst quicksand--mxc-system
  (delq nil (list (getenv "ProgramFiles") (getenv "ProgramFiles(x86)")))
  "What `system' has in addition to the libraries.")

(defvar quicksand--mxc-warned nil
  "Non-nil once the user was warned that this backend is a prototype.")

(defun quicksand--mxc-path (path)
  "Return the absolute file name PATH as MXC needs it, with backslashes."
  (string-replace "/" "\\" path))

(defun quicksand--mxc-paths (paths)
  "Return those of PATHS that exist, a vector, as MXC needs them."
  (vconcat
   (delete-dups
    (cl-loop for path in paths
             when (file-exists-p path)
             collect (quicksand--mxc-path (file-truename path))))))

(defun quicksand--mxc-quote (argument)
  "Return ARGUMENT quoted for the command line of a Windows program.
Programs split it by the rules of CommandLineToArgvW.  No shell sees it,
so that `shell-quote-argument', which is for cmd.exe, would be wrong."
  (if (string-match-p "\\`[^ \t\n\v\"]+\\'" argument)
      argument
    ;; Backslashes are only special before quotes.
    (concat "\""
            (replace-regexp-in-string
             "\\\\+\\'" "\\&\\&"
             (replace-regexp-in-string "\\(\\\\*\\)\"" "\\1\\1\\\\\""
                                       argument))
            "\"")))

(defun quicksand--mxc-network (access)
  "Return the network policy, an alist, for ACCESS to the network."
  (cl-flet ((policy (egress ingress loopback)
              `((egress (default . ,egress))
                (ingress (default . ,ingress) (hostLoopback . ,loopback)))))
    (pcase access
      ;; A program's connections to itself are not subject to this.
      ((or 'nil 'loopback) (policy "deny" "deny" "deny"))
      ;; Access to private networks, or this machine, would let it accept
      ;; connections, too.
      ('outbound (policy "allow" "deny" "deny"))
      ('full (policy "allow" "allow" "allow"))
      (_ (error "MXC cannot give the network access `%s'" access)))))

(defun quicksand--mxc-request (profile command directory environment)
  "Return the request for MXC, an alist, to run COMMAND in DIRECTORY.
PROFILE is a plist, and ENVIRONMENT a list like `process-environment'.
DIRECTORY can be nil: MXC then chooses one that can be accessed."
  (let* ((write (quicksand--expand-paths (plist-get profile :write) 'mxc))
         (read (cl-set-difference
                (quicksand--expand-paths
                 (append (plist-get profile :read)
                         (quicksand--network-paths profile))
                 'mxc)
                write :test #'equal)))
    `((version . "1.0.0")
      (containment . "processcontainer")
      (process
       (commandLine . ,(mapconcat #'quicksand--mxc-quote command " "))
       ,@(and directory
              `((cwd . ,(quicksand--mxc-path (file-truename directory)))))
       (env . ,(vconcat environment))
       (inheritDefaultEnv . :false))
      (filesystem
       (readonlyPaths . ,(quicksand--mxc-paths read))
       (readwritePaths . ,(quicksand--mxc-paths write)))
      (network . ,(quicksand--mxc-network (plist-get profile :network)))
      (ui (disable . ,(if (plist-get (plist-get profile :mxc) :ui)
                          :false
                        t))
          (clipboard . "none")
          (injection . :false)))))

(defun quicksand--mxc-request-file (request)
  "Return the name of a file with REQUEST, an alist, as JSON.
It has the values of environment variables, so it is private."
  (let* ((json (json-serialize request))
         (file (expand-file-name
                (format "mxc-%s.json" (secure-hash 'sha256 json))
                (quicksand-session-directory)))
         (coding-system-for-write 'binary))
    (unless (file-exists-p file)
      (with-file-modes #o600
        (write-region json nil file nil 'silent)))
    file))

(defun quicksand--mxc (profile command directory home)
  "Return how to run COMMAND in DIRECTORY with MXC.
PROFILE is a plist, and HOME its private home directory or nil.  The
value is that of `quicksand-wrap'."
  (let* ((wxc-exec (quicksand--program
                    "wxc-exec" "install MXC, and add its directory to `exec-path'"))
         (program (or (executable-find (car command))
                      (error "Program `%s' not found" (car command))))
         (tmp (and (plist-get profile :tmp)
                   (let ((temporary-file-directory
                          (quicksand-session-directory)))
                     (make-temp-file "tmp-" t)))))
    (when (string-match-p "\\.\\(?:bat\\|cmd\\)\\'" (downcase program))
      (error "The MXC backend cannot run batch files, such as %s" program))
    (unless quicksand--mxc-warned
      (setq quicksand--mxc-warned t)
      (display-warning
       'quicksand
       (concat "The backend `mxc' is a prototype, and not yet supported."
               "  Do not rely on it to confine programs.")))
    (cons
     (list wxc-exec "--config"
           (quicksand--mxc-request-file
            (quicksand--mxc-request
             (quicksand--merge profile (list :write (list home tmp)))
             (cons (quicksand--mxc-path (expand-file-name program))
                   (cdr command))
             directory
             (apply #'quicksand--environment profile home
                    (append
                     ;; MXC refuses to run programs without these.
                     '("SYSTEMROOT" "LOCALAPPDATA")
                     (and home
                          (let ((home (quicksand--mxc-path home)))
                            (list (concat "HOME=" home)
                                  (concat "USERPROFILE=" home))))
                     (and tmp
                          (let ((tmp (quicksand--mxc-path tmp)))
                            (list (concat "TEMP=" tmp)
                                  (concat "TMP=" tmp)))))))))
     ;; That of the program is in the request; this is for wxc-exec.
     process-environment)))

(defun quicksand--mxc-support (profile)
  "Return how MXC fares with the settings of PROFILE, a plist.
See `quicksand--support'."
  (cl-flet ((capability (name granted denied)
              (cons name (if (quicksand--can-p profile name)
                             granted
                           denied))))
    `((backend limited "it is a prototype, not yet supported or tested")
      (hidden-files unenforced
                    "files that Windows lets all app packages read can be read")
      (read-only-files
       ,@(if (or (eq 'write (plist-get profile :project))
                 (plist-get profile :write)
                 (plist-get profile :home))
             '(unenforced "MXC does not say if files in writable directories, such as .git, can be kept read-only")
           '(ok)))
      (network
       ,@(pcase (plist-get profile :network)
           ('loopback
            '(limited "accepting connections needs a recent build of Windows"))
           ('outbound
            '(limited "private networks and this machine cannot be reached"))
           ('full
            '(limited "connections with this machine need a recent build of Windows"))
           ('relay '(unavailable "MXC cannot give access to a Unix socket"))
           (_ '(ok))))
      ,(capability 'subprocesses '(ok)
                   '(unenforced "MXC cannot prevent it"))
      ,(capability 'jit '(ok) '(unenforced "MXC cannot prevent it"))
      ,(capability 'debug '(limited "it was not tested")
                   '(unenforced "MXC has no setting for it"))
      ,(capability 'nested-sandbox
                   '(unavailable "it is not known to work in MXC")
                   '(unenforced "MXC has no setting for it"))
      (home ,@(if (plist-get profile :home)
                  '(limited "programs that do not find it by HOME or USERPROFILE do not use it")
                '(ok)))
      (tmp ,@(if (plist-get profile :tmp)
                 '(limited "programs that ignore TEMP and TMP do not use it")
               '(ok)))
      (memory ,@(if (plist-get profile :memory)
                    '(unenforced "MXC has no such limit")
                  '(ok)))
      (system-calls unenforced "only those for user interfaces are filtered")
      (ui ,@(if (plist-get (plist-get profile :mxc) :ui)
                '(ok)
              '(limited "programs that load user32.dll do not start without :mxc (:ui t)"))))))

(quicksand-define-backend 'mxc
  :wrap #'quicksand--mxc
  :support #'quicksand--mxc-support
  :libraries quicksand--mxc-libraries
  :system quicksand--mxc-system)

(provide 'quicksand-mxc)
;;; quicksand-mxc.el ends here
