;;; quicksand-elisp.el --- Call Emacs Lisp functions in a sandboxed Emacs  -*- lexical-binding: t; -*-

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

;; Some code is not to be run in the Emacs one works in: parsers written
;; in C, such as libxml2, on untrusted data, for one.  A worker runs it
;; in a subprocess instead: a batch Emacs running quicksand-worker.el
;; and the libraries the worker loads, confined by a sandbox profile, by
;; default `emacs'.  That has no network access, can read Emacs's
;; installation and system libraries, but not the home directory, and
;; can neither write files nor start programs.  It gets its input in a
;; temporary directory of its own, and answers on its standard output.
;;
;;   (defvar my-parser
;;     (quicksand-make-worker
;;      :name "html"
;;      :functions '(("parse" . my-parser--parse))
;;      :load '("my-parser-worker")))
;;
;;   (quicksand-call my-parser "parse" html
;;                   (lambda (status value) ...))
;;
;; The process is started when needed and reused, but not for long, so
;; that an input that takes it over cannot tamper with many others.
;; What it answers is not trusted either: answers are JSON, bounded in
;; size, and must be checked.  They are never read with `read', since
;; strings read could have text properties, such as `display' properties
;; with code that Emacs evaluates when showing them.

;;; Code:

(require 'cl-lib)
(require 'subr-x)
(require 'quicksand)

(quicksand-define-profile 'emacs
                          :base 'minimal
                          :read '(libraries emacs)
                          :environment '("LANG=C.UTF-8")
                          :memory (* 2 1024 1024 1024)
                          ;; Not enforced on macOS.  Without files to write, processes and the
                          ;; network, there is little to gain from them.
                          :accept '(hidden-files jit memory)
                          ;; Emacs for Windows loads user32.dll.
                          :mxc '(:ui t))

(defcustom quicksand-elisp-timeout 10
  "Seconds after which a worker is killed if it has not answered.
Workers can have their own; see `quicksand-make-worker'."
  :type 'number
  :group 'quicksand)

(defcustom quicksand-elisp-idle-timeout 60
  "Seconds after which a worker's process is stopped if it is not used.
Workers can have their own; see `quicksand-make-worker'."
  :type 'number
  :group 'quicksand)

(define-error 'quicksand-error "Sandboxed call failed")

(cl-defstruct (quicksand--worker
               (:constructor quicksand--worker-create)
               (:copier nil))
              "Calls of functions in a sandboxed Emacs, and its process."
              name profile load functions read timeout idle-timeout
              max-requests max-answer
              ;; The process, or nil.
              process
              ;; The request that the process is answering, or nil.
              current
              ;; The requests not yet sent, oldest first.
              queue
              ;; Timer for the end of the current request, or of the idle process.
              timer)

(cl-defstruct (quicksand--request
               (:constructor quicksand--make-request)
               (:copier nil))
              "A call of a function in a worker."
              function kind argument done)

(defvar quicksand--workers nil
  "The workers whose processes are running.")

(cl-defun quicksand-make-worker (&key (name "worker") (profile 'emacs)
                                      load functions read timeout
                                      idle-timeout (max-requests 20)
                                      (max-answer (* 64 1024 1024)))
          "Return a worker: Emacs Lisp functions to call in a sandboxed Emacs.
Nothing is started until it is called, with `quicksand-call'.

NAME is a string, for messages.  PROFILE is the sandbox profile of the
process, `emacs' by default; profiles based on it can give it more.

FUNCTIONS are the functions that can be called: an alist of names, which
are strings without spaces, to symbols, or symbols, called by their
names.  They must be defined in the sandboxed Emacs: built in, or in the
files LOAD.  These are names of files, or of libraries for
`locate-library', which may only require what comes with Emacs or is
loaded before them.  The process can read them, and the files READ.

Each function gets a string, or a value parsed from JSON, as
`quicksand-call' says, and returns a value suitable for
`json-serialize'.

TIMEOUT is how long a call can take, in seconds, by default
`quicksand-elisp-timeout'; IDLE-TIMEOUT how long an idle process is
kept, by default `quicksand-elisp-idle-timeout'.  The process is
replaced after MAX-REQUESTS calls, and killed if it answers more than
MAX-ANSWER bytes."
          (quicksand--worker-create
           :name name :profile profile :load load :read read
           :timeout timeout :idle-timeout idle-timeout
           :max-requests max-requests :max-answer max-answer
           :functions
           (mapcar (lambda (function)
                     (pcase function
                       ((pred symbolp) (cons (symbol-name function) function))
                       (`(,(and name (pred stringp)) . ,(and symbol (pred symbolp)))
                        (cons name symbol))
                       (_ (error "Invalid function of a worker: %S" function))))
                   functions)))

(defun quicksand--worker-file ()
  "Return the file with the program of the processes."
  (file-truename
   (or (locate-library "quicksand-worker")
       (error "Cannot find quicksand-worker.el"))))

(defun quicksand--worker-locate (library)
  "Return the file name of LIBRARY, a file or a library to load."
  (file-truename
   (or (and (file-name-absolute-p library) (file-exists-p library) library)
       (locate-library library)
       (error "Cannot find the library %s" library))))

(defun quicksand--worker-command (worker directory)
  "Return the command running the process of WORKER, and its environment.
The value is a cons, as for `quicksand-wrap'.  DIRECTORY is that of its
input."
  (let ((program (quicksand--worker-file))
        (files (mapcar #'quicksand--worker-locate (quicksand--worker-load worker)))
        (functions (quicksand--worker-functions worker)))
    (dolist (function functions)
      (when (string-match-p "[ \n]" (car function))
        (error "Invalid name of a function of a worker: %S" (car function))))
    (quicksand-wrap
     (quicksand--worker-profile worker)
     `(,(quicksand--emacs) "-Q" "--batch"
       ;; Compiling would need to run and write other things.
       "--eval" "(setq native-comp-jit-compilation nil)"
       "-l" ,program
       ,@(mapcan (lambda (file) (list "-l" file)) files)
       "--eval" ,(let ((print-length nil) (print-level nil))
                   (prin1-to-string `(quicksand-worker-main ',functions))))
     :read (append (list program directory) files
                   (quicksand--worker-read worker)))))

;;;; The process

(defun quicksand--worker-call-timeout (worker)
  "Return the seconds after which a call of WORKER fails."
  (or (quicksand--worker-timeout worker) quicksand-elisp-timeout))

(defun quicksand--worker-set-timer (worker seconds function)
  "Call FUNCTION in SECONDS, instead of what was planned for WORKER.
SECONDS nil plans nothing."
  (when (quicksand--worker-timer worker)
    (cancel-timer (quicksand--worker-timer worker)))
  (setf (quicksand--worker-timer worker)
        (and seconds (run-with-timer seconds nil function))))

(defun quicksand--worker-start (worker backend)
  "Start and return the process of WORKER, confined by BACKEND."
  (let* ((directory (file-truename (make-temp-file "quicksand-worker" t)))
         (default-directory (if (eq backend 'none) temporary-file-directory "/"))
         (name (format "quicksand-%s" (quicksand--worker-name worker)))
         (errors (generate-new-buffer (format " *%s errors*" name) t))
         (process (condition-case err
                      (pcase-let ((`(,command . ,process-environment)
                                   (quicksand--worker-command worker directory)))
                        (make-process
                         :name name
                         :command command
                         :coding 'binary
                         :connection-type 'pipe
                         :noquery t
                         :stderr errors
                         :filter (lambda (process string)
                                   (quicksand--worker-filter worker process string))
                         :sentinel (lambda (process _event)
                                     (quicksand--worker-sentinel worker process))))
                    (error (delete-directory directory t)
                           (kill-buffer errors)
                           (signal (car err) (cdr err))))))
    (when-let* ((pipe (get-buffer-process errors)))
      (set-process-query-on-exit-flag pipe nil)
      (set-process-filter pipe #'quicksand--worker-errors-filter)
      (set-process-sentinel pipe #'ignore))
    (add-hook 'kill-emacs-hook #'quicksand-stop-all-workers)
    (process-put process :directory directory)
    (process-put process :errors errors)
    (process-put process :backend backend)
    (process-put process :requests 0)
    (push worker quicksand--workers)
    (setf (quicksand--worker-process worker) process)))

(defun quicksand--worker-errors-filter (pipe string)
  "Keep the end of the error output STRING of a process, from PIPE."
  (when (buffer-live-p (process-buffer pipe))
    (with-current-buffer (process-buffer pipe)
      (goto-char (point-max))
      (insert string)
      (delete-region (point-min) (max (point-min) (- (point-max) 1000))))))

(defun quicksand-stop-worker (worker)
  "Stop the process of WORKER, if any, leaving the current request alone.
The next call starts another."
  (setq quicksand--workers (delq worker quicksand--workers))
  (when-let* ((process (quicksand--worker-process worker)))
    (setf (quicksand--worker-process worker) nil)
    (set-process-sentinel process #'ignore)
    (delete-process process)
    (ignore-errors (delete-directory (process-get process :directory) t))
    (let ((errors (process-get process :errors)))
      (when (buffer-live-p errors)
        (when-let* ((pipe (get-buffer-process errors)))
          (delete-process pipe))
        (kill-buffer errors)))))

(defun quicksand-stop-all-workers ()
  "Stop the processes of all workers."
  (mapc #'quicksand-stop-worker (copy-sequence quicksand--workers)))

(defun quicksand--worker-live-process (worker)
  "Return the process of WORKER, starting or replacing it if needed."
  (let ((backend (quicksand-current-backend))
        (process (quicksand--worker-process worker)))
    (if (and process (process-live-p process)
             (eq backend (process-get process :backend))
             (< (process-get process :requests)
                (quicksand--worker-max-requests worker)))
        process
      (quicksand-stop-worker worker)
      (quicksand--worker-start worker backend))))

(defun quicksand--worker-failure (worker process what)
  "Return a message saying that WHAT happened to PROCESS of WORKER, and why."
  (let ((errors (process-get process :errors)))
    (when-let* ((pipe (and (buffer-live-p errors) (get-buffer-process errors))))
      (cl-loop repeat 10 while (accept-process-output pipe 0.05)))
    (format "The sandboxed Emacs `%s' (%s) %s: %s"
            (quicksand--worker-name worker)
            (process-get process :backend) what
            (or (and (buffer-live-p errors)
                     (with-current-buffer errors
                       (car (last (split-string (buffer-string) "\n" t)))))
                (format "%s %s" (process-status process)
                        (process-exit-status process))))))

(defun quicksand--worker-write-argument (process request)
  "Write the argument of REQUEST to a file for PROCESS, and return its name."
  (let ((file (expand-file-name "argument" (process-get process :directory)))
        (coding-system-for-write 'binary)
        (write-region-inhibit-fsync t))
    (write-region (quicksand--request-argument request) nil file nil 'silent)
    file))

(defun quicksand--worker-finish (worker request status value)
  "Answer REQUEST of WORKER, if it is the current one, with STATUS and VALUE.
Then go on with the next one."
  (when (and request (eq request (quicksand--worker-current worker)))
    (setf (quicksand--worker-current worker) nil)
    (quicksand--worker-set-timer
     worker
     (and (quicksand--worker-process worker)
          (or (quicksand--worker-idle-timeout worker)
              quicksand-elisp-idle-timeout))
     (lambda () (quicksand-stop-worker worker)))
    (with-demoted-errors "quicksand: %S"
      (funcall (quicksand--request-done request) status value))
    (quicksand--worker-next worker)))

(defun quicksand--worker-fail (worker message)
  "Stop the process of WORKER and fail the current request with MESSAGE."
  (quicksand-stop-worker worker)
  (quicksand--worker-finish worker (quicksand--worker-current worker)
                            'error message))

(defun quicksand--worker-next (worker)
  "Send the next request of WORKER, unless the process is busy."
  (when-let* (((null (quicksand--worker-current worker)))
              (request (pop (quicksand--worker-queue worker))))
    (setf (quicksand--worker-current worker) request)
    (condition-case err
        (let ((process (quicksand--worker-live-process worker))
              (timeout (quicksand--worker-call-timeout worker)))
          (cl-incf (process-get process :requests))
          (process-put process :chunks nil)
          (process-put process :size 0)
          (quicksand--worker-set-timer
           worker timeout
           (lambda ()
             (quicksand--worker-fail
              worker
              (format "The sandboxed Emacs `%s' took more than %s seconds"
                      (quicksand--worker-name worker) timeout))))
          (condition-case err
              (process-send-string
               process
               (concat (quicksand--request-function request) " "
                       (quicksand--request-kind request) " "
                       (encode-coding-string
                        (quicksand--worker-write-argument process request)
                        'utf-8)
                       "\n"))
            (error
             ;; If it ended, say why, unless the sentinel did.
             (if (process-live-p process)
                 (signal (car err) (cdr err))
               (when (eq request (quicksand--worker-current worker))
                 (quicksand--worker-fail
                  worker (quicksand--worker-failure worker process "ended")))))))
      (error
       (when (eq request (quicksand--worker-current worker))
         (quicksand--worker-fail worker (error-message-string err)))))))

(defun quicksand--worker-filter (worker process string)
  "Collect the output STRING of PROCESS of WORKER, and handle answers."
  (when (eq process (quicksand--worker-process worker))
    (let ((current (quicksand--worker-current worker)))
      (cond
       ;; It has nothing to say unasked.
       ((null current) (quicksand-stop-worker worker))
       ((> (cl-incf (process-get process :size) (length string))
           (quicksand--worker-max-answer worker))
        (quicksand--worker-fail
         worker (format "The answer of the sandboxed Emacs `%s' is too large"
                        (quicksand--worker-name worker))))
       (t
        (push string (process-get process :chunks))
        (when (string-suffix-p "\n" string)
          (let ((answer (apply #'concat (nreverse (process-get process :chunks)))))
            (process-put process :chunks nil)
            (pcase (condition-case nil
                       (json-parse-string answer :object-type 'plist)
                     (error 'malformed))
              (`["ok" ,value]
               (quicksand--worker-finish worker current 'ok value))
              (`["error" ,(and message (pred stringp))]
               (quicksand--worker-finish worker current 'error message))
              (_
               (quicksand--worker-fail
                worker (quicksand--worker-failure
                        worker process "gave a malformed answer")))))))))))

(defun quicksand--worker-sentinel (worker process)
  "Fail the current request of WORKER if PROCESS ended."
  (when (and (eq process (quicksand--worker-process worker))
             (not (process-live-p process)))
    (quicksand--worker-fail
     worker (quicksand--worker-failure worker process "ended"))))

;;;; Calls

(defun quicksand-call (worker function argument done)
  "Call FUNCTION with ARGUMENT in the sandboxed Emacs of WORKER.
FUNCTION is the name of one of the worker's functions, a string or a
symbol.  ARGUMENT is a string, which the function gets as it is, or
anything else suitable for `json-serialize', which it gets as
`json-parse-string' returns it with plists for objects.

Then call DONE with STATUS and VALUE: `ok' and the function's value,
parsed from JSON as ARGUMENT would be, which must be checked since the
process is not to be trusted; or `error' and a message.  If the process
cannot be started, DONE is called at once.

Return a function that withdraws the request if it was not sent to the
process yet; otherwise it does nothing, and DONE is still called."
  (let* ((name (if (symbolp function) (symbol-name function) function))
         (request (quicksand--make-request
                   :function name :done done
                   :kind (if (stringp argument) "s" "j")
                   :argument (if (stringp argument)
                                 (encode-coding-string argument 'utf-8-unix)
                               (json-serialize argument)))))
    (unless (assoc name (quicksand--worker-functions worker))
      (error "The worker `%s' has no function %s"
             (quicksand--worker-name worker) name))
    (setf (quicksand--worker-queue worker)
          (nconc (quicksand--worker-queue worker) (list request)))
    (quicksand--worker-next worker)
    (lambda ()
      (setf (quicksand--worker-queue worker)
            (delq request (quicksand--worker-queue worker))))))

(defun quicksand-call-sync (worker function argument)
  "Call FUNCTION with ARGUMENT in the sandboxed Emacs of WORKER, and wait.
Return the function's value, which must be checked since the process
is not to be trusted, or signal `quicksand-error'.  See
`quicksand-call'."
  (let* ((result nil)
         (withdraw (quicksand-call worker function argument
                                   (lambda (status value)
                                     (setq result (cons status value))))))
    (unwind-protect
        (while (not result)
          (accept-process-output nil 0.05))
      (unless result (funcall withdraw)))
    (if (eq (car result) 'ok)
        (cdr result)
      (signal 'quicksand-error (list (cdr result))))))

(provide 'quicksand-elisp)
;;; quicksand-elisp.el ends here
