;;; quicksand-test.el --- Unit tests for sandbox profiles and backends  -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of what profiles mean, and of programs confined by them.  Those
;; that confine programs are skipped if there is no sandbox that works
;; here.  What sandbox-exec is told is tested everywhere, but that it
;; does as told only on macOS.

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'quicksand)
(require 'quicksand-elisp)

(defmacro quicksand-test--with (profiles &rest body)
  "Run BODY with only the PROFILES, an alist, defined, and collect warnings.
In BODY, `warnings' are those shown, last first."
  (declare (indent 1) (debug t))
  `(let ((quicksand--defined ,profiles)
         (quicksand-profiles nil)
         (quicksand--limits-warned nil)
         (warnings nil))
     (ignore warnings)
     (cl-letf (((symbol-function 'display-warning)
                (lambda (_ message &rest _) (push message warnings))))
       ,@body)))

(ert-deftest quicksand-test-inheritance ()
  "Profiles add to lists inherited, and replace the rest."
  (quicksand-test--with
      '((base :base general :read (system) :memory 1 :network full
              :bwrap (:allow (numa) :options ("--a")))
        (child :inherit base :read ("/a") :network nil :capabilities (debug)
               :bwrap (:allow (tracing))))
    (cl-flet ((get (name property)
                (plist-get (quicksand-profile name) property)))
      (should (equal (get 'child :read) '(system "/a")))
      (should (equal (get 'child :memory) 1))
      (should-not (get 'child :network))
      (should (eq 'full (get 'base :network)))
      (should (equal (get 'child :bwrap)
                     '(:allow (numa tracing) :options ("--a"))))
      ;; Users change profiles, also those that others inherit from.
      (setq quicksand-profiles
            '((child :read ("/b") :memory nil)
              (base :read ("/c"))
              (own :inherit child :write ("/d"))))
      (should (equal (get 'child :read) '(system "/c" "/a" "/b")))
      (should-not (get 'child :memory))
      (should (equal (get 'own :write) '("/d")))
      (should (equal (get 'own :capabilities) '(debug)))
      ;; The definitions are as they were.
      (setq quicksand-profiles nil)
      (should (equal (get 'child :read) '(system "/a"))))))

(ert-deftest quicksand-test-redefinition ()
  "There is a warning if another file replaces a profile."
  (let ((dir (make-temp-file "quicksand-define" t))
        (quicksand--definers nil))
    (unwind-protect
        (quicksand-test--with nil
          (cl-flet ((define (file base)
                      (let ((file (expand-file-name file dir)))
                        (make-directory (file-name-directory file) t)
                        (with-temp-file file
                          (insert ";;; -*- lexical-binding: t; -*-\n"
                                  (format "(quicksand-define-profile 'p :base '%s)"
                                          base)))
                        (load file nil t t))))
            (define "a-1/a.el" 'minimal)
            ;; The same file, edited or upgraded, and the same definition.
            (define "a-1/a.el" 'general)
            (define "a-2/a.el" 'minimal)
            (define "b.el" 'minimal)
            (should-not warnings)
            (define "c.el" 'general)
            (should (= 1 (length warnings)))
            (should (string-search "`p', defined by b, is replaced by that of c"
                                   (car warnings)))
            ;; The last one still counts.
            (should (eq 'general (plist-get (quicksand-profile 'p) :base)))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-errors ()
  "Mistakes in profiles are errors, rather than less confinement."
  (dolist (properties '((:bsae general) (:base typo) (:read (system))
                        (:base general :network t)
                        (:base general :capabilities (typo))
                        (:base general :accept (typo))
                        (:base general :home "../x")
                        (:base general :home "a/b")
                        (:base general :home t)
                        (:base general :bwrap (:typo 1))
                        (:base general :bwrap (:rules nil))
                        (:base general :inherit missing)
                        (:base general :inherit test)))
    (quicksand-test--with `((test . ,properties))
      (ert-info ((format "%S" properties))
        (should-error (quicksand-profile 'test)))))
  (should-error (quicksand-profile 'missing))
  (should-error (quicksand--expand-paths '(sytem) 'bwrap)))

(ert-deftest quicksand-test-filter ()
  "Capabilities open the groups of system calls they need, and no others."
  (cl-flet ((allowed (group &rest profile)
              (let ((settings (quicksand--bwrap-settings profile)))
                (or (memq group (plist-get settings :allow))
                    (pcase (plist-get settings :system-calls)
                      (`(allow-except . ,items) (not (memq group items)))
                      (`(deny-except . ,items) (memq group items)))))))
    (dolist (group '(processes signals sockets writable-code debug namespaces
                               mount kernel timers))
      (should-not (allowed group :base 'minimal))
      (should-not (allowed group :base 'minimal :network 'relay)))
    (dolist (group '(processes writable-code debug namespaces mount kernel))
      (should-not (allowed group :base 'general)))
    (dolist (group '(signals sockets timers))
      (should (allowed group :base 'general)))
    (dolist (base '(minimal general))
      (pcase-dolist (`(,capability . ,groups)
                     '((subprocesses processes signals) (jit writable-code)
                       (debug debug) (nested-sandbox namespaces mount)))
        (dolist (group groups)
          (should (allowed group :base base :capabilities (list capability))))
        (should-not (allowed 'kernel :base base
                             :capabilities (list capability))))
      (should (allowed 'sockets :base base :network 'loopback))
      (should (allowed 'unix-client :base base :network 'relay))
      (should (allowed 'numa :base base :bwrap '(:allow (numa)))))))

(ert-deftest quicksand-test-environment ()
  "Only the variables named are kept."
  (let ((process-environment '("A=1" "B=2" "SECRET=3" "EMPTY=")))
    (should (equal (quicksand--environment
                    '(:environment ("A" "EMPTY" "MISSING" "C=x=y")))
                   '("A=1" "EMPTY=" "C=x=y")))
    ;; Heirs change variables inherited, and backends have the last word.
    (should (equal (quicksand--environment
                    '(:environment ("A" "B" "A=/tmp")) nil "B=3")
                   '("A=/tmp" "B=3")))
    (let ((variables '("X={home}/x" (offline "OFF=1"))))
      (should (equal (quicksand--environment
                      `(:environment ,variables :network loopback) "/h")
                     '("X=/h/x" "OFF=1")))
      (should (equal (quicksand--environment
                      `(:environment ,variables :network relay) "/h")
                     '("X=/h/x" "OFF=1")))
      (should (equal (quicksand--environment
                      `(:environment ,variables :network outbound) "/h")
                     '("X=/h/x"))))
    ;; Defaults are names of files outside of the sandbox.
    (let ((process-environment (cons "HOME=/h/u" process-environment)))
      (should (equal (quicksand--environment
                      '(:environment ((default "A" "~/a") (default "D" "~/d")
                                      (default "EMPTY" "~/e"))))
                     '("A=1" "D=/h/u/d" "EMPTY="))))))

(ert-deftest quicksand-test-bwrap ()
  "The options of bubblewrap follow from the profile."
  (let* ((homes (file-truename (make-temp-file "quicksand-homes" t)))
         (quicksand-home-directory homes)
         (process-environment (cons "HOME=/h/u" process-environment)))
    (unwind-protect
        (cl-letf (((symbol-function 'quicksand--program)
                   (lambda (name _) name))
                  ((symbol-function 'executable-find) #'ignore)
                  ((symbol-function 'quicksand--disable-userns-p)
                   #'always))
          (cl-flet ((command (&rest profile)
                      (string-join (car (quicksand--bwrap
                                         profile '("prog" "arg") "/p"
                                         (plist-get profile :home)))
                                   " ")))
            (let ((command (command :base 'minimal
                                    :bwrap '(:system-calls unfiltered)
                                    :read '("/p/a/b" "/p" "/p/w")
                                    :write '("/p/w" "/p/a"))))
              ;; Writable wins, and directories precede their contents.
              (should (string-search (concat "--ro-bind-try /p /p"
                                             " --bind-try /p/a /p/a"
                                             " --ro-bind-try /p/a/b /p/a/b"
                                             " --bind-try /p/w /p/w --remount-ro")
                                     command))
              (should (string-suffix-p "--chdir /p -- prog arg" command))
              (dolist (absent '("--share-net" "--proc" "--tmpfs" "--seccomp"))
                (should-not (string-search absent command))))
            (let ((command (command :base 'general :network 'outbound :tmp t)))
              (dolist (present '("--share-net" "--proc /proc" "--tmpfs /tmp"
                                 "/etc/resolv.conf" "--disable-userns"))
                (should (string-search present command))))
            (should-not (string-search
                         "--share-net" (command :base 'general
                                                :network 'loopback)))
            (should-not (string-search
                         "--disable-userns"
                         (command :base 'general
                                  :capabilities '(nested-sandbox))))
            ;; The private home directory hides the real one, but not what
            ;; the profile allows in it.
            (should (string-search
                     (format "--bind %s %s --bind %s /h/u --ro-bind-try /h/u/lib"
                             "/h/p" "/h/p" "/h/p")
                     (command :base 'general :home "/h/p" :read '("~/lib"))))
            (should-error (command :base 'general :home "/h/p" :write '("~")))))
      (delete-directory homes t))))

(ert-deftest quicksand-test-seatbelt-profile ()
  "The rules for sandbox-exec follow from the profile."
  (let* ((dir (file-truename (make-temp-file "quicksand \"sandbox\"" t)))
         (program (quicksand--emacs)))
    (unwind-protect
        (cl-flet ((rules (&rest profile)
                    (let ((rules (quicksand--seatbelt-profile
                                  profile program)))
                      ;; Balanced, so that nothing escaped its string.
                      (with-temp-buffer
                        (insert rules)
                        (emacs-lisp-mode)
                        (check-parens))
                      rules)))
          (pcase-dolist
              (`(,rules ,present ,absent)
               `((,(rules :base 'minimal :read (list dir "/missing"))
                  ("(deny default)" "(deny network*)"
                   ,(format "(subpath %S)" dir)
                   ,(format "(allow process-exec (literal %S))" program))
                  ("file-write" "process-fork" "allow network" "mach-"
                   "signal" "/missing"))
                 (,(rules :base 'general :write (list dir)
                          :capabilities '(subprocesses))
                  (,(format "file-write* (subpath %S)" dir)
                   "(allow process-exec process-fork)" "FSEvents"
                   "same-sandbox")
                  ("allow network" "trustd" "task-port"))
                 ;; Readable parts of what is writable are protected.
                 (,(rules :base 'general :write (list (file-name-directory dir))
                          :read (list dir))
                  (,(format "\n(deny file-write* (subpath %S))" dir)) ())
                 ;; Nothing to write is not everything.
                 (,(rules :base 'general :write '("/missing")) () ("file-write"))
                 ;; Programs can run others in their process, as bubblewrap
                 ;; allows, but not create processes.
                 (,(rules :base 'general) ("(allow process-exec)\n") ("process-fork"))
                 (,(rules :base 'minimal :network 'loopback)
                  ("localhost:*") ("(remote tcp)" "trustd" "network*)\n(allow network*"))
                 (,(rules :base 'minimal :network 'outbound)
                  ("(remote tcp)" "trustd" "mDNSResponder")
                  ("network-inbound" "network-bind" "(allow network*)"))
                 (,(rules :base 'minimal :network 'relay :socket (concat dir "/s"))
                  (,(format "(deny network*)\n(allow network-outbound (literal %S))\n"
                            (concat dir "/s")))
                  ("(remote" "localhost" "mach-" "mDNSResponder" "(allow network*"))
                 (,(rules :base 'minimal :network 'relay) () ("allow network"))
                 (,(rules :base 'minimal :network 'full)
                  ("(allow network*)" "trustd") ())
                 (,(rules :base 'minimal :capabilities '(debug)
                          :seatbelt '(:rules ("(allow x)")))
                  ("task-port" "(allow x)") ())))
            (dolist (string present)
              (should (string-search string rules)))
            (dolist (string absent)
              (should-not (string-search string rules)))))
      (delete-directory dir))))

(ert-deftest quicksand-test-seatbelt-command ()
  "Programs run by sandbox-exec have their directories."
  (skip-unless (and (executable-find "sh") (not (eq system-type 'windows-nt))))
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (quicksand-home-directory (expand-file-name "homes" dir))
         (quicksand--session-directory nil)
         (kill-emacs-hook nil)
         (quicksand-backend 'sandbox-exec)
         (exec-path (cons dir exec-path))
         ;; The environment changes what "~" is.
         (default-directory "/")
         (fake (expand-file-name "sandbox-exec" dir)))
    (unwind-protect
        (quicksand-test--with
            '((test :base general :capabilities (subprocesses jit) :tmp t
                    :home "x" :environment ("PATH") :accept (hidden-files)))
          ;; It shows its rules, and does not confine anything.
          (with-temp-file fake
            (insert "#!/bin/sh\necho \"$2\"; shift 2; exec \"$@\"\n"))
          (set-file-modes fake #o755)
          (pcase-let ((`(,command . ,process-environment)
                       (quicksand-wrap
                        'test '("sh" "-c" "pwd; echo \"$HOME\"; echo \"$TMPDIR\"")
                        :directory dir)))
            (with-temp-buffer
              (should (eql 0 (apply #'call-process (car command) nil t nil
                                    (cdr command))))
              (let* ((lines (split-string (buffer-string) "\n" t))
                     (tmp (car (last lines)))
                     (home (car (last lines 2)))
                     (pwd (car (last lines 3))))
                (should (equal pwd dir))
                (should (equal home (expand-file-name "homes/x" dir)))
                (should (file-directory-p tmp))
                (should (= #o700 (logand #o777 (file-modes home))))
                ;; Both can be written.
                (should (string-search
                         (format "(allow file-read* file-write* (subpath %S) (subpath %S))"
                                 home (directory-file-name tmp))
                         (buffer-string))))))
          (should-not warnings))
      (quicksand--delete-session-directory)
      (delete-directory dir t))))

(ert-deftest quicksand-test-unshim ()
  "Shims of Xcode's programs are replaced by what they run."
  (skip-unless (and (executable-find "sh") (not (eq system-type 'windows-nt))))
  (let* ((dir (file-name-as-directory
               (file-truename (make-temp-file "quicksand-test" t))))
         (quicksand--shim-directory (expand-file-name "shims/" dir))
         (quicksand--shims (make-hash-table :test #'equal))
         (exec-path (cons dir exec-path))
         (real (expand-file-name "tools/tool" dir))
         (shim (expand-file-name "tool" quicksand--shim-directory))
         (other (expand-file-name "other" quicksand--shim-directory))
         (elsewhere (expand-file-name "tool" dir)))
    (unwind-protect
        (progn
          (dolist (file (list real shim other elsewhere))
            (make-directory (file-name-directory file) t)
            (with-temp-file file (insert "#!/bin/sh\n"))
            (set-file-modes file #o755))
          ;; It knows tool, and says that other is itself.
          (with-temp-file (expand-file-name "xcrun" dir)
            (insert (format "#!/bin/sh\n[ \"$1\" = --show-sdk-path ] && exec echo %s\ncase \"$2\" in tool) echo %s;; other) echo %s;; *) exit 1;; esac\n"
                            dir real other)))
          (set-file-modes (expand-file-name "xcrun" dir) #o755)
          (should (equal (quicksand--unshim shim) real))
          (should (equal (quicksand--unshim other) other))
          ;; Only programs there are shims.
          (should (equal (quicksand--unshim elsewhere) elsewhere))
          ;; What shims run gets the SDK that they would set.
          (let ((quicksand--sdk nil))
            (should (equal (quicksand--sdk-environment '("A=1"))
                           (list (concat "SDKROOT=" dir) "A=1")))
            (should (equal (quicksand--sdk-environment '("SDKROOT=/s"))
                           '("SDKROOT=/s"))))
          ;; Without xcrun, nothing changes.
          (clrhash quicksand--shims)
          (let ((exec-path (cdr exec-path)))
            (cl-letf (((symbol-function 'executable-find) #'ignore))
              (should (equal (quicksand--unshim shim) shim)))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-mirror ()
  "The private home has links to what can be read in the home directory."
  (skip-unless (not (eq system-type 'windows-nt)))
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (real (expand-file-name "real" dir))
         (home (expand-file-name "private" dir))
         (outside (expand-file-name "outside" dir))
         (process-environment (cons (concat "HOME=" real) process-environment)))
    (unwind-protect
        (cl-flet ((in (root &rest names)
                    (expand-file-name (string-join names "/") root)))
          (dolist (directory (list (in real ".cargo/bin") (in real ".cargo/registry")
                                   (in real "go/pkg/mod") (in real "project/src")
                                   (in real "planted/x") (in real "old")
                                   home outside))
            (make-directory directory t))
          ;; The program made these.
          (make-symbolic-link outside (in home "planted"))
          (make-directory (in home "old"))
          (let ((protected
                 (quicksand--mirror
                  home (list (in real ".cargo/bin") (in real ".cargo/registry")
                             (in real "go/pkg/mod")
                             (in real "project") (in real "project/src")
                             (in real "planted/x") (in real "old")
                             (in real "missing") "/usr" real))))
            (should (equal (file-symlink-p (in home ".cargo/bin")) (in real ".cargo/bin")))
            (should (equal (file-symlink-p (in home "go/pkg/mod")) (in real "go/pkg/mod")))
            (should (equal (file-symlink-p (in home "project")) (in real "project")))
            ;; What the program made there is kept aside.
            (should (equal (file-symlink-p (in home "old")) (in real "old")))
            (should (directory-files home nil "\\`old\\.shadowed-"))
            ;; Not through a link of the program's.
            (should-not (directory-files outside nil "\\`[^.]"))
            (should-not (file-exists-p (in home "missing")))
            (should (equal (sort protected)
                           (sort (list (in home ".cargo") (in home ".cargo/bin")
                                       (in home ".cargo/registry") (in home "go")
                                       (in home "go/pkg") (in home "go/pkg/mod")
                                       (in home "project") (in home "old")))))
            ;; Doing it again changes nothing.
            (should (equal (sort (quicksand--mirror
                                  home (list (in real ".cargo/bin")
                                             (in real "go/pkg/mod"))))
                           (sort (list (in home ".cargo") (in home ".cargo/bin")
                                       (in home "go") (in home "go/pkg")
                                       (in home "go/pkg/mod")))))
            (should (= 1 (length (directory-files home nil "\\`old\\.shadowed-"))))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-java-options ()
  "Java is told about the private home, in addition to other options."
  (should (equal (quicksand--java-options '("A=1") "/h/a b")
                 '("JDK_JAVA_OPTIONS=-Duser.home=\"/h/a b\"" "A=1")))
  (should (equal (quicksand--java-options
                  '("JDK_JAVA_OPTIONS=-Xmx1g" "A=1") "/h/\"x")
                 '("JDK_JAVA_OPTIONS=-Xmx1g -Duser.home='/h/\"x'" "A=1")))
  (should (equal (quicksand--java-options '("A=1") "/h/'\"")
                 '("A=1"))))

(ert-deftest quicksand-test-seatbelt-mirror ()
  "Under sandbox-exec, programs find files of the home directory in theirs."
  (skip-unless (and (eq system-type 'darwin)
                    (eql 0 (call-process "sandbox-exec" nil nil nil "-p"
                                         "(version 1)(allow default)" "true"))))
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (real (expand-file-name "real" dir))
         (project (expand-file-name "project" dir))
         (quicksand-home-directory (expand-file-name "homes" dir))
         (quicksand-backend 'sandbox-exec)
         (process-environment (cons (concat "HOME=" real) process-environment)))
    (unwind-protect
        (quicksand-test--with
            '((test :base general :read (system "~/data") :home "x"
                    :capabilities (subprocesses)
                    :environment ("PATH") :accept (hidden-files)))
          (make-directory (expand-file-name "data" real) t)
          (make-directory project)
          (write-region "x" nil (expand-file-name "data/f" real) nil 'silent)
          (should (equal (quicksand-test--sh
                          'test project
                          "cat \"$HOME/data/f\"" "touch \"$HOME/new\""
                          "rm \"$HOME/data\""
                          "mv \"$HOME/data\" \"$HOME/moved\""
                          "touch \"$HOME/data/g\"")
                         '("yes" "yes" "no" "no" "no"))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-support ()
  "What a backend cannot grant is an error; what it cannot enforce, a warning."
  (quicksand-test--with
      '((plain :base general :accept (hidden-files jit))
        (limited :inherit plain :memory 1 :network loopback)
        (strict :inherit limited :strict t)
        (nested :inherit plain :capabilities (nested-sandbox))
        (outbound :inherit plain :network outbound))
    (cl-flet ((check (name backend)
                (quicksand--check-support
                 name (quicksand-profile name) backend)))
      (check 'plain 'sandbox-exec)
      (should-not warnings)
      (check 'limited 'sandbox-exec)
      (check 'limited 'sandbox-exec)
      (should (= 1 (length warnings)))
      (should (string-search ":accept (network memory)" (car warnings)))
      (should-error (check 'strict 'sandbox-exec))
      (should-error (check 'nested 'sandbox-exec))
      ;; As the warning says.
      (setq quicksand-profiles '((limited :accept (network memory))))
      (check 'strict 'sandbox-exec)
      (should (= 1 (length warnings)))
      ;; Without a sandbox, only strict profiles mind.
      (setq quicksand-profiles nil)
      (check 'limited 'none)
      (should (= 1 (length warnings)))
      (should-error (check 'strict 'none))
      ;; Bubblewrap.
      (check 'outbound 'bwrap)
      (should (string-search "network (it can accept" (car warnings)))
      (when (quicksand-seccomp-architecture)
        (setq warnings nil)
        (check 'nested 'bwrap)
        (should-not warnings))
      (let ((system-configuration "s390x-ibm-linux-gnu"))
        (check 'plain 'bwrap)
        (should (string-search "system-calls (there are no filters"
                               (car warnings)))))))

(ert-deftest quicksand-test-builtin ()
  "There are no warnings about the profiles defined here."
  (let ((defined quicksand--defined))
    (quicksand-test--with defined
      (dolist (backend '(bwrap sandbox-exec))
        (when (or (eq backend 'sandbox-exec) (executable-find "bwrap"))
          (dolist (name '(emacs))
            (quicksand--check-support
             name (quicksand-profile name) backend))))
      (when (quicksand-seccomp-architecture)
        (should-not warnings)))))

(ert-deftest quicksand-test-describe ()
  "The description says what is allowed and enforced."
  (let ((quicksand-backend 'sandbox-exec)
        (quicksand-profiles nil))
    (save-window-excursion
      (quicksand-describe-profile 'emacs)
      (with-current-buffer (help-buffer)
        (goto-char (point-min))
        (should (re-search-forward "subprocesses +denied +ok$" nil t))
        (should (re-search-forward "^  memory +unenforced: .*(accepted)$" nil t))
        (kill-buffer)))))

(ert-deftest quicksand-test-filter-file ()
  "Files of filters are reused, and written again if deleted."
  (let ((quicksand--session-directory nil)
        (kill-emacs-hook nil))
    (unwind-protect
        (let ((file (quicksand--filter-file "\1\377")))
          (should (equal file (quicksand--filter-file "\1\377")))
          (should-not (equal file (quicksand--filter-file "\2")))
          (delete-directory quicksand--session-directory t)
          (setq file (quicksand--filter-file "\1\377"))
          (should (= 2 (file-attribute-size (file-attributes file)))))
      (quicksand--delete-session-directory))
    (should-not quicksand--session-directory)))

(ert-deftest quicksand-test-relay ()
  "Profiles with a relay need its socket, and see no other network."
  (quicksand-test--with
      '((relay :base minimal :network relay) (none :base minimal))
    (cl-letf (((symbol-function 'quicksand--program)
               (lambda (name _) name))
              ((symbol-function 'executable-find) #'ignore)
              ((symbol-function 'quicksand--disable-userns-p) #'always))
      (dolist (backend '(bwrap none))
        (let ((quicksand-backend backend))
          (unless (eq backend 'none)
            (should-error (quicksand-wrap 'relay '("p"))))
          (should-error (quicksand-wrap 'none '("p") :socket "/s"))
          (should (quicksand-wrap 'relay '("p") :socket "/s"))))
      (let* ((quicksand-backend 'bwrap)
             (command (string-join (car (quicksand-wrap
                                         'relay '("p") :socket "/s/s"))
                                   " ")))
        (should (string-search "--ro-bind-try /s/s /s/s" command))
        (should (string-search "/etc/ssl" command))
        (should-not (string-search "--share-net" command))
        (should-not (string-search "/etc/resolv.conf" command))))
    (when (quicksand-seccomp-architecture)
      (should-not warnings))))

(defconst quicksand-test--server
  '(server :base general :project read :read (system program) :tmp t
           :environment ("HOME" "PATH" "LANG" "LC_ALL" "LC_CTYPE" "USER"
                         "LOGNAME" "TZ")
           :accept (hidden-files jit))
  "A profile for servers working on a project, which they can read.")

(ert-deftest quicksand-test-none ()
  "Without a sandbox, commands and the environment are unchanged."
  (let ((quicksand-backend 'none)
        (quicksand-profiles (list quicksand-test--server)))
    (should (equal (quicksand-wrap 'server '("a" "b"))
                   (cons '("a" "b") process-environment)))))

(defun quicksand-test--sh (name directory &rest tests)
  "Return the results of the shell commands TESTS in the sandbox NAME.
They run in DIRECTORY, which they can write.  Each is \"yes\" or \"no\"."
  (pcase-let ((`(,command . ,process-environment)
               (quicksand-wrap
                name (list "sh" "-c"
                           (mapconcat
                            (lambda (test)
                              (format "if { %s; } >/dev/null 2>&1; then echo yes; else echo no; fi"
                                      test))
                            tests "\n"))
                :write (list directory) :directory directory)))
    (with-temp-buffer
      (setq default-directory "/")
      (should (eql 0 (apply #'call-process (car command) nil '(t nil) nil
                            (cdr command))))
      (split-string (buffer-string) "\n" t))))

(ert-deftest quicksand-test-server ()
  "Programs run as servers for a project can use it, and little else."
  (skip-unless (pcase system-type
                 ('gnu/linux
                  (and (executable-find "bwrap")
                       (eql 0 (call-process "bwrap" nil nil nil "--unshare-all"
                                            "--ro-bind" "/" "/" "true"))))
                 ('darwin
                  (eql 0 (call-process "sandbox-exec" nil nil nil "-p"
                                       "(version 1)(allow default)" "true")))))
  (let* ((project (file-truename (make-temp-file "quicksand-project" t)))
         (homes (file-truename (make-temp-file "quicksand-homes" t)))
         (secret (file-truename (make-temp-file "quicksand-secret")))
         (quicksand-home-directory homes)
         (quicksand-backend 'auto)
         (quicksand-profiles
          (list quicksand-test--server
                '(home :inherit server :home "x"
                       :capabilities (subprocesses))
                '(nested :inherit home :capabilities (nested-sandbox))))
         (process-environment (cons "QUICKSAND_SECRET=x" process-environment)))
    (unwind-protect
        (cl-flet ((try (name &rest tests)
                    (apply #'quicksand-test--sh
                           name project tests)))
          (should (equal (try 'home
                              "touch a" "touch \"${TMPDIR:-/tmp}/x\""
                              "echo x | cat" "test -z \"$QUICKSAND_SECRET\""
                              "touch /usr/x"
                              (concat "cat " (shell-quote-argument secret)))
                         '("yes" "yes" "yes" "yes" "no" "no")))
          (should (file-exists-p (expand-file-name "a" project)))
          ;; Compilers find their files, by any name of theirs.
          (dolist (cc '("/bin/cc" "/usr/bin/cc"))
            (when (and (file-executable-p cc)
                       (let ((default-directory project))
                         (with-temp-file "main.c"
                           (insert "int main(void) { return 0; }\n"))
                         (eql 0 (call-process cc nil nil nil "main.c"))))
              (should (equal (try 'home (concat cc " main.c -o b && ./b"))
                             '("yes")))))
          ;; Without subprocesses, programs can still run others in their
          ;; process, as wrapper scripts do.
          (pcase-dolist (`(,script ,output)
                         '(("exec /bin/echo exec" "exec\n")
                           ("/bin/echo forked; true" "")))
            (pcase-let ((`(,command . ,process-environment)
                         (quicksand-wrap 'server
                                       (list "sh" "-c" script)
                                       :project project)))
              (with-temp-buffer
                (setq default-directory "/")
                (apply #'call-process (car command) nil '(t nil) nil
                       (cdr command))
                (should (equal (buffer-string) output)))))
          ;; Programs that link the LibreSSL of macOS, as rustup does, start
          ;; without access to the network.
          (when (and (eq system-type 'darwin) (file-executable-p "/usr/bin/curl"))
            (should (equal (try 'home "/usr/bin/curl --version") '("yes"))))
          ;; The home directory is kept.
          (should (equal (try 'home "touch ~/x" "test -e ~/x") '("yes" "yes")))
          (should (equal (try 'home "test -e ~/x") '("yes")))
          (should (file-exists-p (expand-file-name "x/x" homes)))
          (when (eq system-type 'gnu/linux)
            (let ((nested "bwrap --unshare-all --ro-bind / / true"))
              (should (equal (try 'home nested) '("no")))
              (should (equal (try 'nested nested) '("yes"))))))
      (delete-file secret)
      (delete-directory homes t)
      (delete-directory project t))))

(ert-deftest quicksand-test-resolve-paths ()
  "Paths that depend on the program, project and environment are found."
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (process-environment (append '("DIR=/d" "UNSET") process-environment)))
    (unwind-protect
        (cl-flet ((resolve (path &optional command create)
                    (quicksand--resolve-paths
                     (list path) command dir create))
                  (file (name) (expand-file-name name dir)))
          (should (equal (resolve 'system) '(system)))
          (should (equal (resolve '(env "DIR" "/e")) '("/d")))
          (should (equal (resolve '(env "UNSET" "/e")) '("/e")))
          (should (equal (resolve '(env "UNSET" "/e" "a" "b/c")) '("/e/a" "/e/b/c")))
          (should-not (resolve '(env "UNSET" nil "a")))
          (should (equal (resolve '(call list)) (list dir)))
          ;; Of the project, but not where its links lead.
          (should (equal (resolve '(project "a/b")) (list (file "a/b"))))
          (should-not (file-exists-p (file "a")))
          (should (resolve '(project "a/b") nil t))
          (should (file-directory-p (file "a/b")))
          (make-symbolic-link "/" (file "out"))
          (should-not (resolve '(project "out/tmp/quicksand-x") nil t))
          (should-not (resolve '(project "../x")))
          (should (equal (resolve '(option "-data") '("p" "-data" "/x")) '("/x")))
          (should-not (resolve '(option "-data") '("p" "-data")))
          ;; Programs, by links, with what is installed with them.
          (make-directory (file "app/bin") t)
          (make-directory (file "bin"))
          (write-region "" nil (file "app/bin/prog"))
          (set-file-modes (file "app/bin/prog") #o755)
          (make-symbolic-link "../app/bin/prog" (file "bin/prog"))
          (let ((exec-path (list (file "bin"))))
            (should (equal (sort (resolve '(program "prog")))
                           (list (file "app/") (file "app/bin/") (file "bin/"))))
            (should-not (resolve '(program "missing")))
            (should (member (file "a")
                            (resolve 'program
                                     (list "prog" (concat "--x=" (file "a"))))))
            ;; Not the home directory, by accident.
            (let ((process-environment
                   (cons (concat "HOME=" (file "bin")) process-environment)))
              (should-not (member (file "bin/")
                                  (resolve '(program "prog"))))
              (should-not (member dir (resolve 'program (list "prog" dir)))))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-bwrap-mounts ()
  "Symbolic links stay links if their targets are there."
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t))))
    (unwind-protect
        (cl-flet ((file (name) (expand-file-name name dir)))
          (make-directory (file "usr/bin") t)
          (make-directory (file "p"))
          (make-symbolic-link "usr/bin" (file "bin"))
          (make-symbolic-link "bin" (file "usr/sbin"))
          (make-symbolic-link "../usr" (file "p/.git"))
          (cl-flet ((mounts (read write)
                      (mapcar (pcase-lambda (`(,to ,option ,from))
                                (list (file-relative-name to dir) option
                                      (file-relative-name from dir)))
                              (quicksand--bwrap-mounts
                               (mapcar #'file read) (mapcar #'file write)))))
            (should (equal (mounts '("usr" "bin") nil)
                           '(("bin" "--symlink" "usr/bin")
                             ("usr" "--ro-bind-try" "usr"))))
            ;; The target is not there.
            (should (equal (mounts '("bin") nil)
                           '(("bin" "--ro-bind-try" "bin"))))
            ;; It is in a directory that is there.
            (should (equal (mounts '("usr" "usr/sbin") nil)
                           '(("usr" "--ro-bind-try" "usr"))))
            ;; Things in the link.
            (should (equal (mounts '("usr" "bin" "bin/x") '("bin/y"))
                           '(("bin" "--symlink" "usr/bin")
                             ("usr" "--ro-bind-try" "usr")
                             ("usr/bin/x" "--ro-bind-try" "bin/x")
                             ("usr/bin/y" "--bind-try" "bin/y"))))
            ;; What is protected in a writable directory.
            (should (equal (mounts '("usr" "p/.git") '("p"))
                           '(("usr" "--ro-bind-try" "usr")
                             ("p/.git" "--ro-bind-try" "p/.git")
                             ("p" "--bind-try" "p"))))))
      (delete-directory dir t))))

(ert-deftest quicksand-test-project ()
  "Profiles say how projects can be accessed, and which home they get."
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (homes (file-truename (make-temp-file "quicksand-homes" t)))
         (quicksand-home-directory homes)
         (quicksand-backend 'bwrap))
    (unwind-protect
        (quicksand-test--with
            '((no :base general)
              (read :base general :project read :home "x")
              (write :base general :project write :home "x"))
          (cl-letf (((symbol-function 'quicksand--program)
                     (lambda (name _) name))
                    ((symbol-function 'quicksand--disable-userns-p)
                     #'always))
            (cl-flet ((command (name project &rest external)
                        (string-join (car (quicksand-wrap
                                           name '("p") :project project
                                           :external external))
                                     " ")))
              (should-not (string-search (concat "bind-try " dir)
                                         (command 'no dir)))
              (should (string-search (concat "--ro-bind-try " dir " ")
                                     (command 'read dir)))
              (should (string-search
                       (format "--bind-try %s %s --ro-bind-try %s/.git " dir dir dir)
                       (command 'write dir)))
              (should (string-search (concat "--chdir " dir) (command 'no dir)))
              ;; Other directories of the project.
              (dolist (name '(read write))
                (should (string-search "--ro-bind-try /ext /ext"
                                       (command name dir "/ext/"))))
              (should-not (string-search "/ext" (command 'no dir "/ext/")))
              (should-error (command 'read dir "/"))
              ;; One home for each project.
              (command 'read temporary-file-directory)
              (should (= 2 (length (directory-files
                                    (expand-file-name "x" homes) nil "\\`[^.]"))))
              ;; Neither the home directory nor what it is in.
              (let ((process-environment (cons (concat "HOME=" dir "/a")
                                               process-environment)))
                (should-error (command 'read (concat dir "/a")))
                (should-error (command 'read dir))
                (command 'no dir)))))
      (delete-directory dir t)
      (delete-directory homes t))))

(ert-deftest quicksand-test-command ()
  "Commands can set the environment, without showing its values."
  (skip-unless (executable-find "env"))
  (let ((process-environment '("KEEP=1" "SECRET=hush" "CHANGE=2"))
        (default-directory "/"))
    (cl-letf (((symbol-function 'quicksand-wrap)
               (lambda (_ command &rest _)
                 (cons command '("KEEP=1" "CHANGE=3" "NEW=4")))))
      (let ((command (quicksand-command 'x (list (executable-find "env")))))
        (should-not (string-search "hush" (string-join command " ")))
        (should-not (member "KEEP=1" command))
        (with-temp-buffer
          (apply #'call-process (car command) nil t nil (cdr command))
          (let ((lines (split-string (buffer-string) "\n" t)))
            (dolist (line '("KEEP=1" "CHANGE=3" "NEW=4"))
              (should (member line lines)))
            (should-not (string-search "SECRET" (buffer-string)))))))))

(ert-deftest quicksand-test-mxc-quote ()
  "Arguments are quoted by the rules of CommandLineToArgvW."
  (pcase-dolist (`(,argument ,quoted)
                 '(("a" "a") ("" "\"\"") ("a b" "\"a b\"")
                   ("c:\\a\\" "c:\\a\\") ("c:\\a b\\" "\"c:\\a b\\\\\"")
                   ("a\"b" "\"a\\\"b\"") ("a\\\"b" "\"a\\\\\\\"b\"")
                   ("a\\b c" "\"a\\b c\"") ("%A%&b" "%A%&b")))
    (should (equal quoted (quicksand--mxc-quote argument)))))

(ert-deftest quicksand-test-mxc-network ()
  "MXC allows no more of the network than the profile."
  (pcase-dolist (`(,access . ,expected)
                 '((nil "deny" "deny" "deny") (loopback "deny" "deny" "deny")
                   (outbound "allow" "deny" "deny")
                   (full "allow" "allow" "allow")))
    (let-alist (quicksand--mxc-network access)
      (should (equal expected (list .egress.default .ingress.default
                                    .ingress.hostLoopback)))))
  (should-error (quicksand--mxc-network 'relay)))

(ert-deftest quicksand-test-mxc-default ()
  "The prototype for Windows is not chosen automatically."
  (let ((quicksand-backend 'auto)
        (quicksand--warned t))
    (dolist (system-type '(gnu/linux darwin windows-nt cygwin))
      (should-not (eq 'mxc (quicksand-current-backend))))))

(ert-deftest quicksand-test-mxc-support ()
  "What MXC does not enforce is said."
  (quicksand-test--with
      '((plain :base general)
        (strict :inherit plain :strict t)
        (relay :inherit plain :network relay)
        (reader :inherit plain :project read)
        (writer :inherit plain :project write))
    (cl-flet ((check (name)
                (quicksand--check-support name (quicksand-profile name) 'mxc)))
      (check 'plain)
      (should (string-search "subprocesses (MXC cannot" (car warnings)))
      (should-not (string-search "read-only-files" (car warnings)))
      (check 'reader)
      (should-not (string-search "read-only-files" (car warnings)))
      (check 'writer)
      (should (string-search "read-only-files" (car warnings)))
      (should-error (check 'strict))
      (should-error (check 'relay)))))

(ert-deftest quicksand-test-mxc-command ()
  "MXC gets a request with what the profile says, and nothing else."
  (let* ((dir (file-truename (make-temp-file "quicksand-mxc" t)))
         (project (expand-file-name "project" dir))
         (exec-path (list dir))
         (exec-suffixes '(""))
         (quicksand-home-directory (expand-file-name "homes" dir))
         (quicksand-backend 'mxc)
         (quicksand--mxc-warned nil)
         (process-environment
          (append '("SYSTEMROOT=C:\\Windows" "LOCALAPPDATA=C:\\L" "KEEP=k"
                    "QUICKSAND_SECRET=x")
                  process-environment)))
    (unwind-protect
        (quicksand-test--with
            `((tool :base general :project write :home "h" :tmp t
                    :read (,dir "/does/not/exist") :environment ("KEEP")))
          (make-directory (expand-file-name ".git" project) t)
          (dolist (name '("wxc-exec" "tool" "tool.cmd"))
            (with-temp-file (expand-file-name name dir))
            (set-file-modes (expand-file-name name dir) #o700))
          (cl-flet ((native (file)
                      (string-replace "/" "\\" (expand-file-name file dir))))
            (pcase-let ((`((,program ,option ,file) . ,environment)
                         (quicksand-wrap 'tool '("tool" "a b")
                                         :project project)))
              (should (equal program (expand-file-name "wxc-exec" dir)))
              (should (equal option "--config"))
              ;; So that `quicksand-command' does not need the program env.
              (should (eq environment process-environment))
              (should (= #o600 (file-modes file)))
              (should (cl-some (lambda (message)
                                 (string-search "not yet supported" message))
                               warnings))
              (let-alist (with-temp-buffer
                           (insert-file-contents file)
                           (json-parse-buffer :object-type 'alist
                                              :array-type 'list
                                              :false-object nil))
                (should (equal .version "1.0.0"))
                (should (equal .containment "processcontainer"))
                (should (equal .process.commandLine
                               (concat (native "tool") " \"a b\"")))
                (should (equal .process.cwd (native "project")))
                (should-not .process.inheritDefaultEnv)
                (dolist (variable '("SYSTEMROOT=C:\\Windows"
                                    "LOCALAPPDATA=C:\\L" "KEEP=k"))
                  (should (member variable .process.env)))
                (should-not (cl-some (lambda (variable)
                                       (string-search "SECRET" variable))
                                     .process.env))
                (should (equal .filesystem.readonlyPaths
                               (list (string-replace "/" "\\" dir) (native "project/.git"))))
                ;; The project, and the private directories.
                (should (= 3 (length .filesystem.readwritePaths)))
                (should (member (native "project") .filesystem.readwritePaths))
                (should (eq t .ui.disable))
                (should (equal .network.egress.default "deny"))))
            (should-error (quicksand-wrap 'tool '("tool.cmd")
                                          :project project))))
      (delete-directory dir t))))

(provide 'quicksand-test)
;;; quicksand-test.el ends here
