;;; quicksand-run-test.el --- Unit tests for running programs in a sandbox  -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of `quicksand-run'.  Those that confine programs are skipped if
;; there is no sandbox that works here.

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'quicksand-run)

(defmacro quicksand-run-test--with (backend &rest body)
  "Run BODY with BACKEND and the profile `test' only."
  (declare (indent 1) (debug t))
  `(let ((quicksand-backend ,backend)
         (quicksand--defined
          '((test :base minimal :read (libraries program)
                  :capabilities (subprocesses)
                  :environment ("LANG=C.UTF-8")
                  :accept (hidden-files jit memory))))
         (quicksand-profiles nil))
     (unwind-protect (progn ,@body)
       (quicksand-run-stop-all))))

(defun quicksand-run-test--sh (script &rest options)
  "Return what `quicksand-run-sync' gives for the shell SCRIPT.
OPTIONS are its keyword arguments."
  (apply #'quicksand-run-sync 'test
         (list (executable-find "sh") "-c" script) options))

(ert-deftest quicksand-run-test-unconfined ()
  "Status, output, errors, input and limits."
  (skip-unless (executable-find "sh"))
  (quicksand-run-test--with 'none
    (should (equal (quicksand-run-test--sh "echo out; echo err >&2; exit 3")
                   '(3 "out\n" "err\n")))
    (should (equal (quicksand-run-test--sh "cat" :input "in")
                   '(0 "in" "")))
    (should (eq 'size (car (quicksand-run-test--sh "yes" :max-size 1000))))
    (should (eq 'time (car (quicksand-run-test--sh "sleep 60" :timeout 0.2))))
    (should (eq 'killed (car (quicksand-run-test--sh "kill -9 $$"))))
    ;; Without a sandbox, it runs in its directory.
    (let ((dir (file-truename (make-temp-file "quicksand-test" t))))
      (unwind-protect
          (should (equal (cadr (quicksand-run-test--sh "pwd" :directory dir))
                         (concat dir "\n")))
        (delete-directory dir t)))
    (should (equal (quicksand-run-describe "x" 'time "")
                   "x was stopped: it took too long"))
    (should (equal (quicksand-run-describe "x" 2 "a\nlast line\n")
                   "x failed: last line"))
    (should (equal (quicksand-run-describe "x" 2 "")
                   "x failed: exit status 2"))))

(ert-deftest quicksand-run-test-stop ()
  "Programs stopped do not call back."
  (skip-unless (executable-find "sh"))
  (quicksand-run-test--with 'none
    (let* ((called nil)
           (stop (quicksand-run 'test (list "sh" "-c" "sleep 60")
                                (lambda (&rest _) (setq called t)))))
      (should (= 1 (length quicksand-run--runs)))
      (funcall stop)
      (should-not quicksand-run--runs)
      (accept-process-output nil 0.1)
      (should-not called))))

(ert-deftest quicksand-run-test-confined ()
  "Confined programs see what their profile gives them, and READ."
  (skip-unless (and (eq system-type 'gnu/linux) (executable-find "bwrap")
                    (eql 0 (call-process "bwrap" nil nil nil "--unshare-all"
                                         "--ro-bind" "/" "/" "true"))))
  (let ((visible (file-truename (make-temp-file "quicksand-visible" nil nil "v")))
        (secret (file-truename (make-temp-file "quicksand-secret" nil nil "s"))))
    (unwind-protect
        (quicksand-run-test--with 'bwrap
          (cl-flet ((cat (file)
                      (quicksand-run-test--sh
                       (concat "cat " (shell-quote-argument file))
                       :read (list visible))))
            (should (equal (cat visible) '(0 "v" "")))
            (pcase-let ((`(,status ,output ,_) (cat secret)))
              (should-not (eql status 0))
              (should (equal output "")))))
      (delete-file visible)
      (delete-file secret))))

(provide 'quicksand-run-test)
;;; quicksand-run-test.el ends here
