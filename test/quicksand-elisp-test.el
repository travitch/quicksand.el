;;; quicksand-elisp-test.el --- Unit tests for sandboxed Emacs Lisp  -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of the processes calling Emacs Lisp functions.  Those that
;; confine them are skipped if there is no sandbox that works here.

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'quicksand-elisp)

(defconst quicksand-elisp-test--functions
  (expand-file-name "fixtures/quicksand-test-functions.el"
                    (file-name-directory (or load-file-name buffer-file-name)))
  "The file with the functions that the workers of the tests call.")

(load quicksand-elisp-test--functions nil t)

(defvar quicksand-elisp-test--worker nil
  "The worker of the current test.")

(defmacro quicksand-elisp-test--with (backend &rest body)
  "Run BODY with BACKEND and a new worker, stopped after BODY.
In BODY, `worker' is the worker."
  (declare (indent 1) (debug t))
  `(let* ((quicksand-backend ,backend)
          (quicksand--warned nil)
          (worker (quicksand-make-worker
                   :name "test"
                   :load (list quicksand-elisp-test--functions)
                   :functions '(("parse-html" . quicksand-test-functions-parse-html)
                                quicksand-test-functions-sum
                                quicksand-test-functions-try)))
          (quicksand-elisp-test--worker worker))
     (unwind-protect (progn ,@body)
       (quicksand-stop-worker worker))))

(defun quicksand-elisp-test--wait (pred)
  "Wait until PRED holds, for at most 10s, and return its value."
  (let ((end (+ (float-time) 10)))
    (while (and (not (funcall pred)) (< (float-time) end))
      (accept-process-output nil 0.01))
    (funcall pred)))

(defun quicksand-elisp-test--call (function argument)
  "Return (STATUS VALUE) for FUNCTION of the current worker and ARGUMENT."
  (let (result)
    (quicksand-call quicksand-elisp-test--worker function argument
                    (lambda (&rest args) (setq result args)))
    (quicksand-elisp-test--wait (lambda () result))))

(defun quicksand-elisp-test--works-p ()
  "Return non-nil if there is a sandbox that works here."
  (pcase system-type
    ('gnu/linux
     (and (executable-find "bwrap")
          (eql 0 (call-process "bwrap" nil nil nil "--unshare-all"
                               "--ro-bind" "/" "/" "true"))))
    ('darwin
     (and (executable-find "sandbox-exec")
          (eql 0 (call-process "sandbox-exec" nil nil nil
                               "-p" "(version 1)(allow default)" "true"))))))

(defun quicksand-elisp-test--check-calls ()
  "Check that calls in the process give what they give in this Emacs."
  (dolist (html (list "" "text" "<br>"
                      "<p id=a class='b c'>h&eacute;llo → <b>w\n</b><!-- x --></p>"
                      "<a href>x</a><p>\"\\\t</p>"
                      ;; Deeper than JSON can be nested.
                      (concat (apply #'concat (make-list 60 "<div>")) "deep")
                      ;; Larger than a pipe's buffer.
                      (apply #'concat (make-list 20000 "<p>paragraph</p>"))
                      ;; Bytes that are not UTF-8.
                      "<p>a\x3fffffz</p>"))
    (should (equal (quicksand-elisp-test--call "parse-html" html)
                   (list 'ok (quicksand-test-functions-parse-html html)))))
  ;; Arguments other than strings are JSON.
  (should (equal (quicksand-elisp-test--call 'quicksand-test-functions-sum
                                             [1 2 3.5])
                 '(ok (:sum 6.5 :count 3))))
  (should (equal (quicksand-call-sync quicksand-elisp-test--worker
                                      "quicksand-test-functions-sum" [])
                 '(:sum 0 :count 0)))
  ;; Errors in the function.
  (pcase-let ((`(,status ,message)
               (quicksand-elisp-test--call "parse-html" [1 2])))
    (should (eq status 'error))
    (should (stringp message)))
  (should-error (quicksand-call-sync quicksand-elisp-test--worker
                                     "parse-html" [1 2])
                :type 'quicksand-error)
  ;; Only the worker's functions.
  (should-error (quicksand-call quicksand-elisp-test--worker "eval" "x" #'ignore)))

(ert-deftest quicksand-elisp-test-unconfined ()
  "Calls in an unconfined process."
  (quicksand-elisp-test--with 'none
    (quicksand-elisp-test--check-calls)))

(ert-deftest quicksand-elisp-test-confined ()
  "Calls in a confined process."
  (skip-unless (quicksand-elisp-test--works-p))
  (quicksand-elisp-test--with 'auto
    (quicksand-elisp-test--check-calls)
    (should-not (eq 'none (process-get (quicksand--worker-process worker)
                                       :backend)))))

(defun quicksand-elisp-test--try (&rest attempts)
  "Return which ATTEMPTS succeed in the process of the current worker.
Each attempt is a form; its value is non-nil if it succeeds without an
error.  The process is new, so that it has the current profiles."
  (quicksand-stop-worker quicksand-elisp-test--worker)
  (append (quicksand-call-sync quicksand-elisp-test--worker
                               'quicksand-test-functions-try
                               (prin1-to-string attempts))
          nil))

(ert-deftest quicksand-elisp-test-confinement ()
  "The process can neither read other files, nor write, nor connect."
  (skip-unless (quicksand-elisp-test--works-p))
  (let* ((dir (file-truename (make-temp-file "quicksand-test" t)))
         (input (expand-file-name "input" dir))
         (secret (file-truename (make-temp-file "quicksand-secret" nil nil "x")))
         (server (make-network-process :name "quicksand-test" :server t
                                       :host "127.0.0.1" :service t :noquery t))
         (connect `(make-network-process
                    :name "x" :host "127.0.0.1"
                    :service ,(process-contact server :service)))
         (listen '(make-network-process :name "x" :server t :host "127.0.0.1"
                                        :service t))
         (run `(call-process ,(quicksand--emacs) nil t nil "--version")))
    (write-region "x" nil input nil 'silent)
    (unwind-protect
        (quicksand-elisp-test--with 'auto
          (setf (quicksand--worker-read worker) (list input))
          (cl-flet ((try (&rest forms)
                      (mapcar (lambda (v) (eq v t))
                              (apply #'quicksand-elisp-test--try forms))))
            (should (equal (try `(insert-file-contents ,input)
                                `(insert-file-contents ,secret)
                                `(write-region "x" nil ,(concat dir "/x"))
                                '(progn (write-region "x" nil "/x") t)
                                run connect listen
                                '(getenv "HOME") '(getenv "PATH"))
                           '(t nil nil nil nil nil nil nil nil)))
            ;; Check the check: these can succeed.
            (let ((quicksand-profiles
                   `((emacs :read (,secret) :network full
                            :capabilities (subprocesses)))))
              (should (equal (try `(insert-file-contents ,secret) run connect
                                  listen)
                             '(t t t t))))
            (when (eq (quicksand-current-backend) 'bwrap)
              (let ((quicksand-profiles '((emacs :network loopback))))
                (should (equal (try connect listen) '(nil t))))
              (should (equal (try '(file-exists-p "/usr/bin")
                                  `(file-exists-p ,secret)
                                  '(progn (write-region "x" nil "/dev/shm/x") t))
                             '(nil nil nil)))
              ;; The filter of system calls alone blocks the network.
              (when (quicksand-seccomp-architecture)
                (let ((quicksand-profiles
                       '((emacs :bwrap (:options ("--share-net"))))))
                  (should (equal (try connect listen) '(nil nil))))))))
      (delete-process server)
      (delete-file secret)
      (delete-directory dir t))))

(ert-deftest quicksand-elisp-test-backend ()
  "`auto' depends on the system; a missing program is an error."
  (quicksand-elisp-test--with 'auto
    (let ((warnings 0))
      (cl-letf (((symbol-function 'display-warning)
                 (lambda (&rest _) (cl-incf warnings))))
        (let ((system-type 'gnu/linux))
          (should (eq (quicksand-current-backend) 'bwrap)))
        (let ((system-type 'darwin))
          (should (eq (quicksand-current-backend) 'sandbox-exec)))
        (should (= warnings 0))
        (let ((system-type 'windows-nt))
          (should (eq (quicksand-current-backend) 'none))
          (should (eq (quicksand-current-backend) 'none)))
        (should (= warnings 1))
        (let ((system-type 'berkeley-unix))
          (should-error (quicksand-current-backend))))))
  (quicksand-elisp-test--with 'bwrap
    (let ((exec-path nil))
      (pcase-let ((`(,status ,message) (quicksand-elisp-test--call "parse-html" "x")))
        (should (eq status 'error))
        (should (string-search "install bubblewrap" message))
        (should (string-search "quicksand-backend" message)))
      (should-not (quicksand--worker-process worker)))))

(ert-deftest quicksand-elisp-test-queue ()
  "Requests are answered in order; those not sent can be withdrawn."
  (quicksand-elisp-test--with 'none
    (let (log)
      (cl-flet ((ask (name)
                  (quicksand-call worker "parse-html" name
                                  (lambda (_ _) (push name log)))))
        (ask "a")
        (let ((withdraw (ask "b")))
          (ask "c")
          (funcall withdraw))
        (quicksand-elisp-test--wait (lambda () (member "c" log)))
        (should (equal log '("c" "a")))))))

(ert-deftest quicksand-elisp-test-workers ()
  "Workers have processes of their own."
  (quicksand-elisp-test--with 'none
    (let ((other (quicksand-make-worker
                  :name "other" :functions '(("upcase" . upcase)))))
      (unwind-protect
          (progn
            (should (equal (quicksand-call-sync other "upcase" "abc") "ABC"))
            (should-error (quicksand-call other "parse-html" "x" #'ignore))
            (should (eq 'ok (car (quicksand-elisp-test--call "parse-html" "x"))))
            (should-not (eq (quicksand--worker-process worker)
                            (quicksand--worker-process other)))
            (should (memq other quicksand--workers))
            (quicksand-stop-all-workers)
            (should-not (quicksand--worker-process worker))
            (should-not (quicksand--worker-process other)))
        (quicksand-stop-worker other))))
  (should-error (quicksand-make-worker :functions '((1 . upcase)))))

(ert-deftest quicksand-elisp-test-replaced ()
  "The process is reused, then replaced, and its directory deleted."
  (quicksand-elisp-test--with 'none
    (quicksand-elisp-test--call "parse-html" "x")
    (let* ((first (quicksand--worker-process worker))
           (dir (process-get first :directory)))
      (should (file-directory-p dir))
      (quicksand-elisp-test--call "parse-html" "x")
      (should (eq first (quicksand--worker-process worker)))
      (process-put first :requests (quicksand--worker-max-requests worker))
      (should (eq 'ok (car (quicksand-elisp-test--call "parse-html" "x"))))
      (should-not (eq first (quicksand--worker-process worker)))
      (should-not (process-live-p first))
      (should-not (file-exists-p dir)))
    ;; When idle, it is stopped.
    (setf (quicksand--worker-idle-timeout worker) 0.05)
    (quicksand-elisp-test--call "parse-html" "x")
    (should (quicksand-elisp-test--wait
             (lambda () (null (quicksand--worker-process worker)))))))

(ert-deftest quicksand-elisp-test-failures ()
  "A process that dies, hangs or misbehaves is an error, then replaced."
  (skip-unless (executable-find "sh"))
  (pcase-dolist (`(,script . ,expected)
                 ;; They read first: writing to a process that is gone
                 ;; ends Emacs in batch mode, by SIGPIPE.
                 '(("read x; echo oops >&2; exit 3" . "ended: oops")
                   ("read x; exit 3" . "ended")
                   ("sleep 60" . "took more than")
                   ("read x; echo 'not json'; sleep 60" . "malformed answer")
                   ("read x; echo '[1,\"p\",0]'; sleep 60" . "malformed answer")
                   ("read x; echo '{\"error\":\"x\"}'; sleep 60" . "malformed answer")
                   ("read x; echo '[\"error\",\"why\"]'; sleep 60" . "why")
                   ("read x; yes; sleep 60" . "too large")))
    (quicksand-elisp-test--with 'none
      (setf (quicksand--worker-timeout worker) 1
            (quicksand--worker-max-answer worker) 100000)
      (cl-letf (((symbol-function 'quicksand--worker-command)
                 (lambda (&rest _)
                   (cons (list "sh" "-c" script) process-environment))))
        (pcase-let ((`(,status ,message)
                     (quicksand-elisp-test--call "parse-html" "x")))
          (should (eq status 'error))
          (should (string-search expected message))))
      (quicksand-stop-worker worker)
      (should (eq 'ok (car (quicksand-elisp-test--call "parse-html" "x")))))))

(provide 'quicksand-elisp-test)
;;; quicksand-elisp-test.el ends here
