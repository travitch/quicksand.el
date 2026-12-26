;;; quicksand.el --- Run programs and Emacs Lisp in a sandbox  -*- lexical-binding: t; -*-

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

;; Author: Tristan Ravitch
;; Version: 0.1.0
;; Package-Requires: ((emacs "30.1"))
;; Keywords: processes, tools
;; URL: https://github.com/travitch/quicksand.el

;;; Commentary:

;; quicksand confines programs that process untrusted data, or that are
;; not trusted themselves, by sandboxes of the operating system.
;;
;; `quicksand-wrap' returns the command that runs a program confined as
;; a profile says.  A profile says what the program may do, not how
;; that is enforced: which files it can read and write, how it can use
;; the network, what it finds in its environment, and its capabilities,
;; such as creating processes.  A backend, chosen by `quicksand-backend',
;; translates this: to options of bubblewrap and a filter of system
;; calls (quicksand-bwrap.el, quicksand-seccomp.el) on Linux, or to rules
;; for sandbox-exec (quicksand-seatbelt.el) on macOS.  There is a
;; prototype for Windows (quicksand-mxc.el), not yet supported, which
;; must be chosen explicitly.
;;
;; Backends differ in what they can do; `quicksand--support' knows how
;; each fares with every setting.  A program does not start if a
;; capability that it needs cannot be granted.  If a restriction is not
;; enforced, there is a warning, or an error if the profile is strict.
;; M-x quicksand-describe-profile shows all of it.
;;
;; `quicksand-define-profile' defines a profile, possibly based on
;; another; users can change profiles and add their own in
;; `quicksand-profiles'.  The library defines only `emacs', in
;; quicksand-elisp.el; applications define the profiles they need.
;;
;; On top of this:
;;
;; - `quicksand-run' (quicksand-run.el) runs a program once,
;;   asynchronously, and gives its output, bounded in size and time.
;; - `quicksand-call' (quicksand-elisp.el) calls Emacs Lisp functions in
;;   a sandboxed batch Emacs, kept running for a while, and gives their
;;   values as JSON, which cannot carry code.
;; - `quicksand-command' gives a command for other libraries, such as
;;   Eglot, to start themselves.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'quicksand-policy)
(require 'quicksand-bwrap)
(require 'quicksand-seatbelt)
(require 'quicksand-mxc)

;;;; What backends can do

(defun quicksand--support (profile backend)
  "Return how BACKEND fares with the settings of PROFILE, a plist.
The value is a list of (SETTING STATUS NOTE).  STATUS is

- `ok';
- `limited': something allowed does not work for all programs;
- `unavailable': something allowed does not work;
- `unenforced': something not allowed is possible, at least partly.

NOTE is a string that says more, or nil."
  (if-let* ((support (quicksand--backend-get backend :support)))
      (funcall support profile)
    (mapcar (lambda (limit)
              (list limit 'unenforced "there is no sandbox"))
            quicksand--limits)))

(defvar quicksand--limits-warned nil
  "The warnings about restrictions not enforced that were shown.")

(defun quicksand--check-support (name profile backend)
  "Check that BACKEND can do what PROFILE, a plist named NAME, says.
Signal an error if it cannot grant something, or not enforce something
and PROFILE is strict; otherwise warn about the latter, once."
  (let* ((support (quicksand--support profile backend))
         (accepted (plist-get profile :accept))
         (unenforced (cl-loop for (setting status note) in support
                              when (and (eq status 'unenforced)
                                        (not (memq setting accepted)))
                              collect (cons setting note))))
    (pcase-dolist (`(,setting ,status ,note) support)
      (when (eq status 'unavailable)
        (error "Sandbox profile `%s' needs `%s', but %s" name setting note)))
    (when (and unenforced
               ;; No sandbox is the user's choice, or was warned about.
               (or (not (eq backend 'none)) (plist-get profile :strict)))
      (let ((message
             (format "Sandbox profile `%s' is not fully enforced by %s: %s.  To accept this, add (%s :accept %S) to `quicksand-profiles'."
                     name backend
                     (mapconcat (pcase-lambda (`(,setting . ,note))
                                  (format "%s (%s)" setting note))
                                unenforced ", ")
                     name (mapcar #'car unenforced))))
        (cond
         ((plist-get profile :strict) (error "%s" message))
         ((not (member message quicksand--limits-warned))
          (push message quicksand--limits-warned)
          (display-warning 'quicksand message)))))))

(defun quicksand-describe-profile (name)
  "Show what the sandbox profile NAME allows, and how that is enforced here."
  (interactive
   (list (intern (completing-read
                  "Sandbox profile: "
                  (delete-dups
                   (mapcar #'car (append quicksand-profiles
                                         quicksand--defined)))
                  nil t))))
  (let* ((profile (quicksand-profile name))
         (backend (quicksand-current-backend))
         (accepted (plist-get profile :accept)))
    (with-help-window (help-buffer)
      (princ (format "Sandbox profile `%s', enforced by %s\n\n" name
                     (if (eq backend 'none) "nothing" backend)))
      (cl-loop for (key value) on profile by #'cddr
               do (princ (format "%-15s %S\n" key value)))
      (princ "\nWhat it can read, besides the program and its project:\n")
      (dolist (path (quicksand--expand-paths
                     (quicksand--resolve-paths
                      (append (plist-get profile :read)
                              (quicksand--network-paths profile))
                      nil nil)
                     backend))
        (when (file-exists-p path)
          (princ (format "  %s\n" path))))
      (princ "\nHow it is enforced:\n")
      (pcase-dolist (`(,setting ,status ,note)
                     (quicksand--support profile backend))
        (princ (format "  %-15s %-8s %s%s%s\n" setting
                       (cond
                        ((not (assq setting quicksand-capabilities)) "")
                        ((quicksand--can-p profile setting) "allowed")
                        (t "denied"))
                       status
                       (if note (format ": %s" note) "")
                       (if (and (eq status 'unenforced) (memq setting accepted))
                           " (accepted)"
                         "")))))))

;;;; Running programs

(cl-defun quicksand-wrap (name command
                               &key read write project external directory
                               socket)
          "Return how to run COMMAND, a list of strings, in a sandbox.
NAME is that of a sandbox profile.  The value is
\(COMMAND . ENVIRONMENT): the command to run instead, and the value that
`process-environment' must have to do so.  As that may change HOME, bind
`default-directory' to a name without \"~\", too.  See also
`quicksand-command'.

PROJECT is the directory of the project that COMMAND is for; the
profile says how it can be accessed.  EXTERNAL are more directories that
belong to it, only to be read, if the profile gives access to it.  READ
and WRITE are more paths to read, or to read and write.  DIRECTORY is
where COMMAND runs, by default PROJECT; without a sandbox it runs in
`default-directory'.  SOCKET is the file name of the Unix socket that a
profile with the :network `relay' needs.

Signal an error if there is no sandbox and `quicksand-backend'
does not allow that, or if the sandbox cannot do what the profile needs."
          (let* ((backend (quicksand-current-backend))
                 (profile (quicksand--merge (quicksand-profile name)
                                            (list :read read :write write)))
                 (project (and project
                               (directory-file-name (expand-file-name project))))
                 (directory (if directory
                                (directory-file-name (expand-file-name directory))
                              project))
                 ;; Programs may use either name.
                 (projects (and project (list project (file-truename project))))
                 (access (plist-get profile :project)))
            (unless (or (eq backend 'none) (quicksand--backend-get backend :wrap))
              (error "Unknown `quicksand-backend': %S" backend))
            (if (eq 'relay (plist-get profile :network))
                ;; Where there is no sandbox, there may be no Unix sockets either.
                (unless (or socket (eq backend 'none))
                  (error "Sandbox profile `%s' needs a socket to connect to" name))
              (when socket
                (error "Sandbox profile `%s' does not use a socket" name)))
            (quicksand--check-support name profile backend)
            (if (eq backend 'none)
                ;; Windows programs do not run without some of the environment.
                (cons command process-environment)
              (when (and project access)
                (dolist (root (cons project external))
                  (when (quicksand--holds-home-p root)
                    (error "Not running %s in a sandbox for %s, which has your home directory"
                           (car command) root))))
              (cl-flet ((resolve (key create &rest more)
                          (append (quicksand--resolve-paths
                                   (plist-get profile key) command project create)
                                  more)))
                       (setq profile
                             (plist-put
                              (plist-put profile :read
                                         (apply #'resolve :read nil
                                                (append
                                                 (if (eq access 'write)
                                                     (mapcar (lambda (project)
                                                               (expand-file-name ".git" project))
                                                             projects)
                                                   (and access projects))
                                                 (and access external)
                                                 (and access (mapcar #'file-truename external)))))
                              :write (apply #'resolve :write t
                                            (and (eq access 'write) projects)))))
              (when socket
                ;; To see it, for bubblewrap; its rule is that of the network, for
                ;; sandbox-exec.
                (setq profile (plist-put profile :read
                                         (cons socket (plist-get profile :read)))
                      profile (plist-put profile :socket socket)))
              (funcall (quicksand--backend-get backend :wrap)
                       profile command directory
                       (quicksand--home profile project)))))

(defun quicksand-command (name command &rest args)
  "Return the command that runs COMMAND in a sandbox.
It is like that of `quicksand-wrap', which gets NAME, COMMAND and
ARGS, but sets the environment itself.  So, it is for when something
else starts the process; that must be with the current value of
`process-environment'."
  (pcase-let ((`(,wrapped . ,environment)
               (apply #'quicksand-wrap name command args)))
    (if (eq environment process-environment)
        wrapped
      ;; Not with `env -i', which would need all values as arguments, for
      ;; all users of the machine to see.
      (let ((names (delete-dups
                    (cons "DISPLAY" ; Emacs may add it.
                          (mapcar (lambda (variable)
                                    (car (split-string variable "=")))
                                  process-environment)))))
        (append
         (list (quicksand--program "env" "it is needed to run programs"))
         (cl-loop for name in names
                  unless (cl-some (lambda (variable)
                                    (string-prefix-p (concat name "=") variable))
                                  environment)
                  append (list "-u" name))
         (cl-loop for variable in environment
                  for (name . _) = (split-string variable "=")
                  unless (equal variable (concat name "=" (getenv name)))
                  collect variable)
         wrapped)))))

(provide 'quicksand)
;;; quicksand.el ends here
