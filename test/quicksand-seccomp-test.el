;;; quicksand-seccomp-test.el --- Unit tests for system call filters  -*- lexical-binding: t; -*-

;;; Commentary:

;; Filters are run by an interpreter of the instructions they use, so
;; that those for all architectures can be tested.

;;; Code:

(require 'ert)
(require 'cl-lib)
(require 'quicksand-seccomp)

(defun quicksand-seccomp-test--run (filter audit number arguments)
  "Return the action of FILTER for the call NUMBER with ARGUMENTS.
AUDIT is the call's architecture, as the kernel numbers it."
  (cl-labels ((word (string at)
                (cl-loop for i below 4
                         sum (ash (aref string (+ at i)) (* 8 i)))))
    (let ((pc 0) (a 0) result)
      (while (not result)
        (let* ((at (* 8 pc))
               (code (+ (aref filter at) (ash (aref filter (1+ at)) 8)))
               (k (word filter (+ at 4))))
          (cl-incf pc)
          (cl-flet ((jump (test) (cl-incf pc (aref filter (+ at (if test 2 3))))))
            (pcase code
              (#x20 (setq a (pcase k
                              (0 number)
                              (4 audit)
                              (_ (logand #xffffffff
                                         (ash (or (nth (/ (- k 16) 8) arguments) 0)
                                              (if (zerop (% k 8)) 0 -32)))))))
              (#x54 (setq a (logand a k)))
              (#x15 (jump (= a k)))
              (#x35 (jump (>= a k)))
              (#x45 (jump (/= 0 (logand a k))))
              (#x06 (setq result k))
              (_ (error "Unknown instruction %x" code))))))
      result)))

(defun quicksand-seccomp-test--call (filter architecture call &rest arguments)
  "Return what FILTER does on ARCHITECTURE with CALL and ARGUMENTS.
That is t if it is allowed, or the number of the error."
  (let ((action (quicksand-seccomp-test--run
                 filter
                 (cadr (assq architecture quicksand-seccomp--architectures))
                 (quicksand-seccomp--number call architecture)
                 arguments)))
    (if (= action #x7fff0000)
        t
      (should (= #x50000 (logand action #xffff0000)))
      (logand action #xffff))))

(ert-deftest quicksand-seccomp-test-conditions ()
  "Each test of arguments matches what it should."
  (pcase-dolist (`(,condition ,matching ,other)
                 '(((0 in 1 2 3) (1 2 3 #x500000001) (0 4))
                   ((0 not-in 1 2) (0 3) (1 2))
                   ((0 any-bits 6) (2 4 7) (0 1 8))
                   ((0 no-bits 6) (0 1 8) (2 4 7))
                   ((0 bits 6 2) (2 3) (0 4 6))
                   ((0 null) (0) (1 #x100000000))))
    (let ((filter (quicksand-seccomp-filter
                   `(deny-except (read ,condition) (write)) nil 'x86_64)))
      (dolist (value matching)
        (should (eq t (quicksand-seccomp-test--call filter 'x86_64 'read value))))
      (dolist (value other)
        (should (= 38 (quicksand-seccomp-test--call filter 'x86_64 'read value))))
      ;; Rules after it are still reached.
      (should (eq t (quicksand-seccomp-test--call filter 'x86_64 'write)))))
  ;; All the conditions of a rule must hold.
  (let ((filter (quicksand-seccomp-filter
                 '(allow-except (read EAFNOSUPPORT (0 in 1) (2 any-bits 4)))
                 nil 'x86_64)))
    (should (= 97 (quicksand-seccomp-test--call filter 'x86_64 'read 1 0 4)))
    (should (eq t (quicksand-seccomp-test--call filter 'x86_64 'read 1 4 0)))
    (should (eq t (quicksand-seccomp-test--call filter 'x86_64 'read 0 0 4)))))

(ert-deftest quicksand-seccomp-test-foreign ()
  "Calls by programs for other architectures fail."
  (let ((filter (quicksand-seccomp-filter '(allow-except) nil 'x86_64)))
    (should (= #x7fff0000 (quicksand-seccomp-test--run filter #xc000003e 1 nil)))
    ;; i386 and x32.
    (should (= #x50026 (quicksand-seccomp-test--run filter #x40000003 1 nil)))
    (should (= #x50026 (quicksand-seccomp-test--run
                        filter #xc000003e #x40000001 nil)))))

(ert-deftest quicksand-seccomp-test-groups ()
  "The groups cover what they say, on every architecture."
  (dolist (arch '(x86_64 aarch64 riscv64))
    (let ((strict (quicksand-seccomp-filter
                   '(deny-except start basic memory read-files descriptors threads)
                   nil arch))
          (loose (quicksand-seccomp-filter
                  '(allow-except kernel mount namespaces debug io-uring
                                 terminal-input rare-sockets)
                  nil arch)))
      (pcase-dolist
          (`(,call ,in-strict ,in-loose)
           '(((read) t t) ((execve) t t)
             ((socket 2) 38 t) ((socket 40) 38 97)
             ((connect) 38 t) ((kill) 38 t) ((ptrace) 38 1) ((mount) 38 1)
             ((io_uring_setup) 38 38) ((clone3) 38 38)
             ;; A thread, a process, a process in a new user namespace.
             ((clone #x3d0f00) t t) ((clone 17) 38 t)
             ((clone #x10000011) 38 1)
             ;; Reading, writing and creating.
             ((openat 0 0 #o2000000) t t) ((openat 0 0 1) 38 t)
             ((openat 0 0 2) 38 t) ((openat 0 0 #o100) 38 t)
             ;; Data, a library's code, writable code, generated code.
             ((mmap 0 1 3 #x22) t t) ((mmap 0 1 5 2) t t)
             ((mmap 0 1 7 2) 38 t) ((mmap 0 1 5 #x22) 38 t)
             ((mprotect 0 1 1) t t) ((mprotect 0 1 5) 38 t)
             ((ioctl 0 #x5401) t t) ((ioctl 0 #x5412) 38 1)
             ((personality #xffffffff) 38 t) ((personality #x40000) 38 1)))
        (ert-info ((format "%s %S" arch call))
          (should (equal in-strict
                         (apply #'quicksand-seccomp-test--call strict arch call)))
          (should (equal in-loose
                         (apply #'quicksand-seccomp-test--call loose arch call))))))))

(ert-deftest quicksand-seccomp-test-unix-client ()
  "Clients of Unix sockets cannot use others, or be servers."
  (dolist (arch '(x86_64 aarch64 riscv64))
    (let ((filter (quicksand-seccomp-filter '(deny-except basic) '(unix-client)
                                            arch)))
      (pcase-dolist (`(,allowed . ,call)
                     '((t socket 1) (nil socket 2) (nil socket 10)
                       (nil socket 16) (t socketpair 1) (t connect)
                       (t sendmsg) (nil bind) (nil listen) (nil accept4)))
        (ert-info ((format "%s %S" arch call))
          (should (eq allowed
                      (eq t (apply #'quicksand-seccomp-test--call
                                   filter arch call)))))))))

(ert-deftest quicksand-seccomp-test-exceptions ()
  "Exceptions, groups or rules, are allowed under either policy."
  (dolist (policy '((allow-except debug kernel) (deny-except basic)))
    (cl-flet ((call (exceptions name)
                (quicksand-seccomp-test--call
                 (quicksand-seccomp-filter policy exceptions 'x86_64)
                 'x86_64 name)))
      (should-not (eq t (call nil 'ptrace)))
      (should (eq t (call '(debug) 'ptrace)))
      (should-not (eq t (call '(debug) 'reboot)))
      (should (eq t (call '((reboot)) 'reboot)))
      (should (eq t (call '((169)) 'reboot)))
      (should-not (eq t (call '((reboot)) 'ptrace))))))

(ert-deftest quicksand-seccomp-test-errors ()
  "Mistakes in policies are errors."
  (dolist (policy '(nil (allow) (allow-except typo) (deny-except (typo))
                        (deny-except (read (0 typo 1))) (deny-except (read (6 in 1)))
                        (deny-except (read (0 in))) (allow-except (read ETYPO))
                        (deny-except (read (0 in #x100000000)))))
    (should-error (quicksand-seccomp-filter policy nil 'x86_64)))
  (should-error (quicksand-seccomp-filter '(allow-except debug) '(typo) 'x86_64))
  (should-error (quicksand-seccomp-filter '(allow-except debug) nil 's390x)))

(ert-deftest quicksand-seccomp-test-numbers ()
  "The numbers are those in the kernel's headers, where installed."
  (pcase-dolist (`(,file ,architecture)
                 '(("/usr/include/asm/unistd_64.h" x86_64)
                   ("/usr/include/asm-generic/unistd.h" aarch64)))
    (when (and (file-readable-p file)
               (or (eq architecture 'aarch64)
                   (eq architecture (quicksand-seccomp-architecture))))
      (with-temp-buffer
        (insert-file-contents file)
        (let ((checked 0))
          (while (re-search-forward
                  "^#define __NR\\(?:3264\\)?_\\([a-z0-9_]+\\)[ \t]+\\([0-9]+\\)$" nil t)
            (let ((name (intern (match-string 1)))
                  (number (string-to-number (match-string 2))))
              (when (and (assq name quicksand-seccomp--calls)
                         (quicksand-seccomp--number name architecture))
                (cl-incf checked)
                (should (equal (list name number)
                               (list name (quicksand-seccomp--number
                                           name architecture)))))))
          (should (> checked 100)))))))

(provide 'quicksand-seccomp-test)
;;; quicksand-seccomp-test.el ends here
