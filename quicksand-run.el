;;; quicksand-run.el --- Run programs in a sandbox and collect their output  -*- lexical-binding: t; -*-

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

;; `quicksand-run' runs a program that processes untrusted data
;; once, asynchronously, confined by a sandbox profile, and gives its
;; output.  The program is not trusted either: its output is bounded in
;; size, and it is killed if it takes too long.  `quicksand-run-sync'
;; waits for it.
;;
;; For instance, with a profile that sees nothing but the system's
;; libraries, the program and the one archive:
;;
;;   (quicksand-define-profile 'my-package-unzip
;;     :base 'minimal
;;     :read '(libraries)
;;     :environment '("LANG=C.UTF-8"))
;;
;;   (quicksand-run 'my-package-unzip
;;                  (list "/usr/bin/unzip" "-p" archive "README")
;;                  (lambda (status output _errors)
;;                    (when (eql status 0) (message "%s" output)))
;;                  :read (list archive))

;;; Code:

(require 'cl-lib)
(require 'quicksand)

(cl-defstruct (quicksand-run--run
               (:constructor quicksand-run--make)
               (:copier nil))
              "A running program."
              process pipe timer done max-size
              (size 0) (chunks nil) (errors ""))

(defconst quicksand-run--max-errors 16384
  "The size of the error output kept: its end.")

(defvar quicksand-run--runs nil
  "The programs running.")

(defun quicksand-run--stop (run)
  "Kill the program of RUN, and forget it.
Return nil if that was done already."
  (when (memq run quicksand-run--runs)
    (setq quicksand-run--runs (delq run quicksand-run--runs))
    (when (quicksand-run--run-timer run)
      (cancel-timer (quicksand-run--run-timer run)))
    (dolist (process (list (quicksand-run--run-process run)
                           (quicksand-run--run-pipe run)))
      (when process
        (set-process-filter process #'ignore)
        (set-process-sentinel process #'ignore)
        (delete-process process)))
    t))

(defun quicksand-run-stop-all ()
  "Kill the programs running, without calling anything back."
  (mapc #'quicksand-run--stop
        (copy-sequence quicksand-run--runs)))

(defun quicksand-run--finish (run status)
  "End RUN, and tell its caller STATUS and what it wrote."
  (when (quicksand-run--stop run)
    (funcall (quicksand-run--run-done run) status
             (apply #'concat (nreverse (quicksand-run--run-chunks run)))
             (decode-coding-string (quicksand-run--run-errors run)
                                   'utf-8))))

(defun quicksand-run--sentinel (run)
  "End RUN if the process and the pipe of its errors have ended.
One may be seen to end before all of the other's output was read."
  (let ((process (quicksand-run--run-process run)))
    (when (and process
               (not (process-live-p process))
               (not (process-live-p (quicksand-run--run-pipe run))))
      (quicksand-run--finish
       run (if (eq 'exit (process-status process))
               (process-exit-status process)
             'killed)))))

(cl-defun quicksand-run (name command done
                              &key input read write project external
                              directory socket
                              (max-size (* 32 1024 1024))
                              (timeout 30))
          "Run COMMAND, a list of strings, by the sandbox profile NAME.
When it ends, call DONE with STATUS, OUTPUT and ERRORS.  STATUS is its
exit status; or `killed', by a signal; or, if it was stopped, `size' as
it wrote more than MAX-SIZE bytes, or `time' as it took more than TIMEOUT
seconds.  OUTPUT is a unibyte string, and ERRORS the end of what it wrote
to standard error.

INPUT is a string to write to its standard input.  READ, WRITE, PROJECT,
EXTERNAL, DIRECTORY and SOCKET are as for `quicksand-wrap'.

Return a function that stops the program; DONE is not called then, nor
before this returns.  Signal an error if there is no sandbox, or COMMAND
cannot be started."
          (add-hook 'kill-emacs-hook #'quicksand-run-stop-all)
          (let* ((default-directory
                  (if (eq 'none (quicksand-current-backend))
                      (file-name-as-directory
                       (expand-file-name (or directory project
                                             temporary-file-directory)))
                    "/"))
                 (run (quicksand-run--make :done done :max-size max-size))
                 (sentinel (lambda (&rest _) (quicksand-run--sentinel run))))
            (pcase-let ((`(,command . ,process-environment)
                         (quicksand-wrap name command :read read :write write
                                         :project project :external external
                                         :directory directory :socket socket)))
              (push run quicksand-run--runs)
              (condition-case err
                  (progn
                    (setf (quicksand-run--run-pipe run)
                          (make-pipe-process
                           :name (format "quicksand-%s errors" name)
                           :noquery t
                           :coding 'binary
                           :filter
                           (lambda (_ string)
                             (let ((all (concat (quicksand-run--run-errors run)
                                                string)))
                               (setf (quicksand-run--run-errors run)
                                     (substring all (- (min (length all)
                                                            quicksand-run--max-errors))))))
                           :sentinel sentinel))
                    (setf (quicksand-run--run-process run)
                          (make-process
                           :name (format "quicksand-%s" name)
                           :command command
                           :coding 'binary
                           :connection-type 'pipe
                           :noquery t
                           :stderr (quicksand-run--run-pipe run)
                           :filter
                           (lambda (_ string)
                             (push string (quicksand-run--run-chunks run))
                             (when (> (cl-incf (quicksand-run--run-size run)
                                               (length string))
                                      max-size)
                               (setf (quicksand-run--run-chunks run) nil)
                               (quicksand-run--finish run 'size)))
                           :sentinel sentinel))
                    (setf (quicksand-run--run-timer run)
                          (run-with-timer timeout nil #'quicksand-run--finish
                                          run 'time))
                    (when input
                      ;; If it has ended already, the sentinel says why.
                      (ignore-errors
                        (process-send-string (quicksand-run--run-process run)
                                             input)
                        (process-send-eof (quicksand-run--run-process run)))))
                (error (quicksand-run--stop run)
                       (signal (car err) (cdr err)))))
            (lambda () (quicksand-run--stop run))))

(defun quicksand-run-sync (name command &rest options)
  "Run COMMAND by the sandbox profile NAME, and wait for it to end.
Return (STATUS OUTPUT ERRORS), as `quicksand-run' gives them to its
callback; OPTIONS are the keyword arguments of `quicksand-run'.  If
waiting is interrupted, by \\[keyboard-quit] for instance, the program
is killed."
  (let* ((result nil)
         (stop (apply #'quicksand-run name command
                      (lambda (&rest values) (setq result values))
                      options)))
    (unwind-protect
        (while (not result)
          (accept-process-output nil 0.05))
      (unless result (funcall stop)))
    result))

(defun quicksand-run-describe (program status errors)
  "Return a message saying how PROGRAM failed.
STATUS and ERRORS are as `quicksand-run' gives them."
  (pcase status
    ('size (format "%s was stopped: it wrote too much" program))
    ('time (format "%s was stopped: it took too long" program))
    (_ (format "%s failed: %s" program
               (or (car (last (split-string errors "[\r\n]+" t "[ \t]+")))
                   (if (eq status 'killed) "killed by a signal"
                     (format "exit status %s" status)))))))

(provide 'quicksand-run)
;;; quicksand-run.el ends here
