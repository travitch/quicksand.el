;;; quicksand-policy.el --- Sandbox profiles: what confined programs may do  -*- lexical-binding: t; -*-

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

;; The part of quicksand that does not depend on the backend: profiles,
;; which say what a program may do, and the paths, environment and home
;; directories that follow from them.  Backends, such as those in
;; quicksand-bwrap.el and quicksand-seatbelt.el, register themselves
;; with `quicksand-define-backend'.  See quicksand.el.

;;; Code:

(require 'cl-lib)
(require 'subr-x)

(defgroup quicksand nil
  "Running programs, and Emacs Lisp, in a sandbox."
  :group 'processes
  :prefix "quicksand-")

(defcustom quicksand-backend 'auto
  "How sandboxed processes are confined.
`bwrap' uses bubblewrap (Linux), `sandbox-exec' the program of that
name (macOS); if the program is missing, the process does not start.  `none'
runs it unconfined.  `auto' is `bwrap' on GNU/Linux, `sandbox-exec'
on macOS, and on Windows `none', with a warning; on other systems
processes do not start, and `none' must be chosen explicitly.

`mxc' uses Microsoft Execution Containers (Windows).  It is a prototype,
not yet supported, and never chosen by `auto'."
  :type '(choice (const :tag "By operating system" auto)
                 (const :tag "bubblewrap" bwrap)
                 (const :tag "sandbox-exec" sandbox-exec)
                 (const :tag "MXC (Windows; prototype, not yet supported)" mxc)
                 (const :tag "No sandbox" none)
                 (symbol :tag "Another backend"))
  :risky t)

(defcustom quicksand-extra-paths nil
  "More files and directories that a sandboxed Emacs may read.
System libraries and Emacs's installation are found automatically; add
to these if Emacs needs libraries in unusual places to start."
  :type '(repeat file)
  :risky t)

;;;; Profiles

(defcustom quicksand-home-directory
  (locate-user-emacs-file "quicksand/homes/")
  "Where the private home directories of sandboxed programs are.
See :home in `quicksand-define-profile'."
  :type 'directory
  :risky t)

(defconst quicksand--properties
  '(:inherit :base :capabilities :network :project :read :write :home :tmp
             :environment :memory :strict :accept :bwrap :seatbelt
             :mxc)
  "The properties of profiles.")

(defconst quicksand--accumulated
  '(:capabilities :read :write :environment :accept
                  ;; In :bwrap and :seatbelt.
                  :allow :options :rules)
  "The properties that add to those inherited instead of replacing them.")

(defconst quicksand--nested
  '((:bwrap :system-calls :allow :options)
    (:seatbelt :rules)
    (:mxc :ui))
  "The properties that are plists, with the properties in those.")

(defconst quicksand-capabilities
  '((subprocesses "Create processes, and run other programs in them.")
    (jit "Generate machine code and run it, as just-in-time compilers do.")
    (debug "Inspect and control other processes of the sandbox.")
    (nested-sandbox "Confine subprocesses further, by a sandbox of its own."))
  "What :capabilities in profiles can have: (NAME DESCRIPTION).")

(defconst quicksand--limits
  '(hidden-files read-only-files network subprocesses jit debug nested-sandbox memory
                 system-calls)
  "What :accept in profiles can have.")

(defvar quicksand--defined nil
  "Alist of the profiles defined by `quicksand-define-profile'.")

(defvar quicksand--definers nil
  "Alist of profiles and the files defining them, by base name.")

(defcustom quicksand-profiles nil
  "Changes to sandbox profiles, and more profiles: an alist (NAME . PLIST).
If there is a profile NAME, the properties in PLIST change it, in the
way that they change an inherited profile.  They are described in
`quicksand-define-profile'.  For instance, this lets programs run
by the profile `my-tool' debug processes and read a directory:

  ((my-tool :capabilities (debug) :read (\"~/.local/lib\")))

`quicksand-describe-profile' shows the result."
  :type '(alist :key-type symbol :value-type plist)
  :risky t)

(defun quicksand-define-profile (name &rest properties)
  "Define the sandbox profile NAME, a symbol, with PROPERTIES.
Names are global: packages should start those of their profiles with
their own name, like those of functions, as in `my-package-unzip'.
The same goes for the names of :home.  Defining a profile again replaces
it, with a warning if another file defined it differently; to change a
profile of something else, use `quicksand-profiles'.

The properties are:

:inherit PROFILE -- Start from the properties of PROFILE.
:base BASE -- `minimal', for programs that only compute, or `general',
  for others.  This is about details of the system that profiles do not
  deal with.  It must be there, or inherited.
:capabilities CAPABILITIES -- What the program may do, a list of names in
  `quicksand-capabilities'.
:network ACCESS -- nil for none; `loopback' to connect to itself through
  a loopback interface; `outbound' to connect to anything, this machine
  included, but not accept connections; `full' for all; `relay' for none
  but a connection to one Unix socket, given by :socket when the program
  is run.  Who listens there decides what can be reached through it;
  for instance, a proxy that only connects to some hosts.
:project ACCESS -- `read' or `write', the access to the project that the
  program is run for, or nil for none.  With `write', the version
  control data in .git can still only be read, and so can directories
  outside of the project's that belong to it (:external, when it is run).
:read PATHS -- Files and directories to read.  Those that do not exist
  are ignored.  See below for what else than file names there can be.
:write PATHS -- Files and directories to read and write.
:home NAME -- A string: have a home directory of its own, in the directory
  NAME of `quicksand-home-directory', one for each project.  It
  is created if needed, and kept, for caches and the like.  Paths in the
  real home directory given by :read and :write are still accessible,
  and are in it, too, by the same names relative to it.
:tmp BOOLEAN -- Whether there is a private directory for temporary files.
:environment VARIABLES -- Names of the environment variables to keep, or
  strings NAME=VALUE; the last one for a variable counts.  In VALUE,
  \"{home}\" is the directory of :home, by a name that is valid outside
  of the sandbox, too.  (offline VARIABLE...) are only for programs
  without access to the network outside of this machine.  (default NAME
  FILE) keeps NAME, or else sets it to FILE, expanded outside of the
  sandbox: for programs that find files in the home directory, which
  :home changes.
:memory BYTES -- Limit of each process's address space, or nil.
:strict BOOLEAN -- Whether not to run if a restriction is not enforced.
:accept LIMITS -- Restrictions that need not be enforced: neither
  :strict nor warnings apply to them.  They have the names that
  `quicksand-describe-profile' shows.

The following are for what the above cannot express:

:bwrap PLIST -- For bubblewrap: :system-calls, a policy as in
  `quicksand-seccomp-filter' to replace that of BASE, or `unfiltered';
  :allow, a list of system calls to allow, as groups in
  `quicksand-seccomp-groups' or rules; and :options, a list of strings.
:seatbelt PLIST -- For sandbox-exec: :rules, a list of strings.
:mxc PLIST -- For MXC, a prototype: :ui, whether the program can use the
  user interface of Windows.  Those that load user32.dll need it to
  start, even if they show nothing.

Properties with lists of things add to those inherited; others replace
them.

Besides file names, PATHS can have:

`libraries' -- The system's libraries.
`system' -- Those, the system's programs, and what they read in /etc.
`emacs' -- The installation of this Emacs.
`program' -- The program run, with the files its arguments name.
\(program NAME) -- The program NAME, as found in variable `exec-path'.
\(env VARIABLE DEFAULT FILE...) -- The value of the environment VARIABLE,
  or else DEFAULT, which may be nil; or just the FILEs in it.
\(project FILE) -- FILE in the project, unless it leads out of it.
\(option NAME) -- The argument that follows NAME in the command run.
\(call FUNCTION) -- The file names that FUNCTION returns, given the
  project's directory, or nil if there is none.

For :write, `project' and `option' create missing directories."
  (declare (indent 1))
  (let ((file (macroexp-file-name))
        (old (assq name quicksand--defined)))
    (when file
      ;; Not the directory or extension: these change when a package is
      ;; upgraded or compiled.
      (setq file (file-name-base (string-remove-suffix ".gz" file)))
      (let ((definer (alist-get name quicksand--definers)))
        (when (and old definer
                   (not (equal file definer))
                   (not (equal (cdr old) properties)))
          (display-warning
           'quicksand
           (format "Sandbox profile `%s', defined by %s, is replaced by that of %s.  Packages should start the names of profiles with their own; to change a profile, use `quicksand-profiles'."
                   name definer file))))
      (setf (alist-get name quicksand--definers) file)))
  (setf (alist-get name quicksand--defined) properties))

(defun quicksand--merge (base properties &optional allowed)
  "Return the plist BASE changed by the plist PROPERTIES.
ALLOWED are the properties there can be, by default those of profiles."
  (setq base (copy-sequence base))
  (cl-loop for (key value) on properties by #'cddr
           for old = (plist-get base key)
           for nested = (alist-get key quicksand--nested)
           do (unless (memq key (or allowed quicksand--properties))
                (error "Unknown sandbox profile property: %S" key))
           (setq base (plist-put
                       base key
                       (cond
                        (nested (quicksand--merge old value nested))
                        ((memq key quicksand--accumulated)
                         (append old value))
                        (t value)))))
  base)

(defun quicksand--check (name profile)
  "Signal an error if PROFILE, the properties of NAME, are invalid."
  (cl-flet ((check (key valid)
              (unless valid
                (error "Sandbox profile `%s' has an invalid %s: %S"
                       name key (plist-get profile key)))))
           (check :base (memq (plist-get profile :base) '(minimal general)))
           (check :network (memq (plist-get profile :network)
                                 '(nil loopback outbound full relay)))
           (check :project (memq (plist-get profile :project) '(nil read write)))
           (check :capabilities (cl-every (lambda (capability)
                                            (assq capability
                                                  quicksand-capabilities))
                                          (plist-get profile :capabilities)))
           (check :accept (cl-subsetp (plist-get profile :accept)
                                      quicksand--limits))
           ;; It names a directory, and must not lead out of its parent.
           (check :home (let ((home (plist-get profile :home)))
                          (or (null home)
                              (and (stringp home)
                                   (string-match-p "\\`[[:alnum:]_][[:alnum:]_.-]*\\'"
                                                   home)))))))

(defun quicksand-profile (name &optional heirs)
  "Return the properties of the sandbox profile NAME, a plist.
They include those inherited and those in `quicksand-profiles'.
HEIRS are the profiles inheriting from it, to detect cycles."
  (when (memq name heirs)
    (error "Sandbox profile `%s' inherits from itself" name))
  (let* ((defined (assq name quicksand--defined))
         (custom (assq name quicksand-profiles))
         (own (if (or defined custom)
                  (quicksand--merge
                   (quicksand--merge nil (cdr defined)) (cdr custom))
                (error "No sandbox profile `%s'" name)))
         (parent (plist-get own :inherit))
         (profile (quicksand--merge
                   (and parent
                        (quicksand-profile parent (cons name heirs)))
                   own)))
    (unless heirs
      (quicksand--check name profile))
    profile))

(defun quicksand--can-p (profile capability)
  "Return non-nil if PROFILE, a plist, has CAPABILITY."
  (memq capability (plist-get profile :capabilities)))

;;;; Backends

(defvar quicksand--backends nil
  "Alist of the backends defined by `quicksand-define-backend'.")

(defun quicksand-define-backend (name &rest properties)
  "Define the backend NAME, a symbol, with PROPERTIES:

:wrap FUNCTION -- Called with PROFILE, a plist with its paths resolved,
  COMMAND, DIRECTORY and HOME; returns what `quicksand-wrap' does.
:support FUNCTION -- Called with PROFILE; returns how the backend fares
  with its settings, as `quicksand--support' says.
:libraries PATHS -- The system's libraries, for the path `libraries'.
:system PATHS -- What the path `system' has in addition to those.
:emacs-paths FUNCTION -- Returns the files of the Emacs installation,
  other than its Lisp, data and native code, that a sandboxed Emacs
  needs; by default, the directory of the program, or its bundle on
  macOS.

`none' is not a backend: it runs programs unconfined."
  (declare (indent 1))
  (setf (alist-get name quicksand--backends) properties))

(defun quicksand--backend-get (backend property)
  "Return PROPERTY of BACKEND, or nil if BACKEND is not defined."
  (plist-get (alist-get backend quicksand--backends) property))

(defvar quicksand--warned nil
  "Non-nil once the user was warned that there is no sandbox.")

(defun quicksand-current-backend ()
  "Return the backend to use: `bwrap', `sandbox-exec', `none' or another.
Signal an error if `quicksand-backend' is `auto' and there is
none for this system."
  (if (not (eq quicksand-backend 'auto))
      quicksand-backend
    (pcase system-type
      ('gnu/linux 'bwrap)
      ('darwin 'sandbox-exec)
      ((or 'windows-nt 'cygwin 'ms-dos)
       (unless quicksand--warned
         (setq quicksand--warned t)
         (display-warning
          'quicksand
          (concat "There is no sandbox for Windows: programs"
                  " processing untrusted data run unconfined.  Set"
                  " `quicksand-backend' to `none' to accept this and"
                  " silence the warning.")))
       'none)
      (_ (error "No sandbox for %s; to do without one, set %s to `none'"
                system-type 'quicksand-backend)))))

(defun quicksand--program (name guidance)
  "Return the absolute name of the program NAME.
If it is not installed, signal an error with GUIDANCE."
  (or (executable-find name)
      (error "Program `%s' not found: %s, or set %s to `none' to do without a sandbox"
             name guidance 'quicksand-backend)))

(defun quicksand--emacs ()
  "Return the file name of this Emacs, symbolic links resolved."
  (file-truename (expand-file-name invocation-name invocation-directory)))

(defun quicksand--emacs-paths (backend)
  "Return the paths that Emacs, run by BACKEND, needs to read.
These are the parts of its installation, which may be anywhere, and
`quicksand-extra-paths'."
  `(,@(cond
       ((quicksand--backend-get backend :emacs-paths)
        (funcall (quicksand--backend-get backend :emacs-paths)))
       ;; Emacs.app finds its files by its bundle, which it cannot open
       ;; without Info.plist and the bundle's directories.
       ((string-match "\\`\\(.*?\\.app\\)/Contents/MacOS/"
                      (quicksand--emacs))
        (list (match-string 1 (quicksand--emacs))))
       (t (list (file-name-directory (quicksand--emacs)))))
    ;; Emacs.app ends if it sees its cached colors, Emacs.clr, but
    ;; cannot read them.  They are nothing secret.  They are in the home
    ;; directory of the user database, whatever HOME is.
    ,@(and (eq system-type 'darwin) (featurep 'ns)
           (list (expand-file-name
                  "Library/Colors"
                  (expand-file-name (concat "~" (user-login-name))))))
    ,lisp-directory ,data-directory ,exec-directory
    ;; The system's directory of native code.
    ,@(last (bound-and-true-p native-comp-eln-load-path))
    ,@quicksand-extra-paths))

(defconst quicksand--network-paths
  '("/etc/resolv.conf" "/etc/hosts" "/etc/nsswitch.conf" "/etc/gai.conf"
    "/etc/services" "/etc/ssl" "/etc/pki" "/etc/ca-certificates"
    ;; macOS.
    "/Library/Keychains" "/System/Library/Keychains"
    "/System/Library/Security" "/private/var/db/mds"
    "/Library/Preferences/com.apple.security.plist")
  "What programs read to use the network: names and certificates.")

(defconst quicksand--certificate-paths
  '("/etc/ssl" "/etc/pki" "/etc/ca-certificates" "/etc/crypto-policies")
  "What programs read to use TLS through a relay, which finds the names.")

(defun quicksand--network-paths (profile)
  "Return the files that PROFILE, a plist, needs to use the network."
  (pcase (plist-get profile :network)
    ((or 'outbound 'full) quicksand--network-paths)
    ('relay quicksand--certificate-paths)))

(defun quicksand--holds-home-p (path)
  "Return non-nil if PATH is the home directory, or holds it."
  (file-in-directory-p "~" path))

(defun quicksand--program-paths (name)
  "Return the directories that the program NAME needs to run, a list.
These are where it is found, following symbolic links, and where it is
installed, as far as this is evident."
  (when-let* ((file (executable-find name)))
    (let* ((real (file-truename file))
           (bin (file-name-directory real))
           (prefix (file-name-directory (directory-file-name bin)))
           (paths (list bin)))
      (cl-loop repeat 20
               while file
               do (push (file-name-directory file) paths)
               (setq file (when-let* ((link (file-symlink-p file)))
                            (expand-file-name
                             link (file-truename (file-name-directory file))))))
      (cond
       ;; Packages of npm need those next to them.
       ((string-match "\\`.*?/node_modules/" real)
        (push (match-string 0 real) paths))
       ((and (equal "bin" (file-name-nondirectory (directory-file-name bin)))
             ;; Not where there are things of other programs.
             (not (member (abbreviate-file-name prefix)
                          '("~/.local/" "~/.cargo/" "~/.config/"))))
        (push prefix paths)))
      (delete-dups
       (cl-loop for path in paths
                if (not (quicksand--holds-home-p path)) collect path
                ;; Not everything there, then.
                else if (equal path bin) collect real)))))

(defun quicksand--argument-paths (command)
  "Return the files and directories that the arguments in COMMAND name."
  (cl-loop for argument in (cdr command)
           for path = (and (string-match "\\(?:\\`\\|[=:]\\)\\(/.*\\)" argument)
                           (match-string 1 argument))
           when (and path (file-exists-p path)
                     (not (quicksand--holds-home-p path)))
           collect path))

(defun quicksand-project-path (file project)
  "Return the name of FILE in PROJECT, or nil if it is not there.
That is, if symbolic links lead elsewhere: the project's files are not
to be trusted."
  (let ((path (expand-file-name file project)))
    (and (string-prefix-p (file-name-as-directory (file-truename project))
                          (file-truename path))
         path)))

(defun quicksand--resolve-paths (paths command project &optional create)
  "Return PATHS with only file names and symbols that depend on the backend.
COMMAND is the one to run, and PROJECT the project's directory; both can
be nil.  With CREATE, create the directories that PATHS says to."
  (cl-loop
   for path in paths
   append
   (pcase path
     ('program (and command
                    (append (quicksand--program-paths (car command))
                            (quicksand--argument-paths command))))
     (`(program ,name) (quicksand--program-paths name))
     (`(env ,variable ,default . ,files)
      (when-let* ((directory (or (getenv variable) default)))
        (if files
            (mapcar (lambda (file) (expand-file-name file directory)) files)
          (list directory))))
     ((or `(project ,_) `(option ,_))
      (when-let* ((file (if (eq (car path) 'project)
                            (and project
                                 (quicksand-project-path
                                  (cadr path) project))
                          (cadr (member (cadr path) command)))))
        (when (and create (not (file-exists-p file)))
          (make-directory file t))
        (list file)))
     (`(call ,function) (funcall function project))
     (_ (list path)))))

(defun quicksand--expand-paths (paths backend)
  "Return the absolute file names that PATHS stands for with BACKEND."
  (delete-dups
   (cl-loop
    for path in paths
    append (pcase path
             ('nil nil)
             ((pred stringp)
              (list (directory-file-name (expand-file-name path))))
             ('libraries (quicksand--backend-get backend :libraries))
             ('system (append (quicksand--backend-get backend :libraries)
                              (quicksand--backend-get backend :system)))
             ('emacs (quicksand--expand-paths
                      (quicksand--emacs-paths backend) backend))
             (_ (error "Unknown path in a sandbox profile: %S" path))))))

(defun quicksand--environment (profile &optional home &rest more)
  "Return the value of `process-environment' that PROFILE, a plist, gives.
HOME is its private home directory, or nil.  MORE are more elements like
those of its property :environment."
  (let ((environment nil)
        (offline (not (memq (plist-get profile :network) '(outbound full)))))
    ;; The last value of a variable counts, so that profiles can change
    ;; those inherited.
    (dolist (variable (cl-loop for element in (plist-get profile :environment)
                               append (pcase element
                                        (`(offline . ,variables)
                                         (and offline variables))
                                        (`(default ,name ,file)
                                         (list (if (getenv name)
                                                   name
                                                 (concat name "="
                                                         (expand-file-name file)))))
                                        (_ (list element)))
                               into variables
                               finally return (append variables more)))
      (pcase-let ((`(,name . ,value) (split-string variable "=")))
        (setf (alist-get name environment nil nil #'equal)
              (if value
                  (string-replace
                   "{home}" (or home "") (substring variable (1+ (length name))))
                (getenv name)))))
    (cl-loop for (name . value) in (nreverse environment)
             when value collect (concat name "=" value))))

(defun quicksand--home (profile project)
  "Return the private home directory of PROFILE, a plist, or nil.
It is that for the directory PROJECT, if non-nil.  Create it if needed."
  (when-let* ((name (plist-get profile :home)))
    (let ((directory (expand-file-name name quicksand-home-directory)))
      (when project
        (let ((project (directory-file-name (file-truename project))))
          (setq directory
                (expand-file-name
                 (format "%s-%s" (file-name-nondirectory project)
                         (substring (secure-hash 'sha256 project) 0 12))
                 directory))))
      (with-file-modes #o700
        (make-directory directory t))
      (file-truename directory))))

(defvar quicksand--session-directory nil
  "This session's directory of files for sandboxes, or nil.")

(defun quicksand--delete-session-directory ()
  "Delete this session's files for sandboxes."
  (when quicksand--session-directory
    (ignore-errors
      (delete-directory quicksand--session-directory t))
    (setq quicksand--session-directory nil)))

(defun quicksand-session-directory ()
  "Return this session's directory of files for sandboxes.
It is private to the user, and deleted when Emacs ends."
  ;; It may have been cleaned up in a long session.
  (unless (and quicksand--session-directory
               (file-directory-p quicksand--session-directory))
    (setq quicksand--session-directory
          (file-truename (make-temp-file "quicksand-session" t)))
    (add-hook 'kill-emacs-hook #'quicksand--delete-session-directory))
  quicksand--session-directory)

(provide 'quicksand-policy)
;;; quicksand-policy.el ends here
