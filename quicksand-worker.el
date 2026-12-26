;;; quicksand-worker.el --- The program of sandboxed Emacs processes  -*- lexical-binding: t; -*-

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

;; The program run by the processes of quicksand-elisp.el: a batch Emacs
;; that sees little more than its own installation, this file and the
;; libraries that its worker loads.  So, this must not require anything
;; that does not come with Emacs.
;;
;; `quicksand-worker-main' reads requests from standard input, one per
;; line: the name of a function, a space, the kind of its argument, a
;; space, and the name of a file with the argument, in UTF-8.  (Large
;; arguments would take long to write to a pipe, blocking Emacs.)  The
;; kind is `s' for a string, given as it is, or `j' for JSON, given as
;; `json-parse-buffer' returns it with plists for objects.  It answers
;; each request on standard output with one line of JSON: ["ok", VALUE]
;; with the function's value, or ["error", MESSAGE].

;;; Code:

(defvar quicksand-worker--functions nil
  "The functions that can be called: an alist of names to functions.")

(defun quicksand-worker--argument (kind file)
  "Return the argument of KIND, \"s\" or \"j\", in FILE."
  (let ((coding-system-for-read 'utf-8-unix))
    (with-temp-buffer
      (insert-file-contents file)
      (pcase kind
        ("s" (buffer-string))
        ("j" (goto-char (point-min))
         (json-parse-buffer :object-type 'plist))))))

(defun quicksand-worker--answer (line)
  "Return the answer to the request LINE, as unibyte JSON."
  (condition-case err
      (if (not (string-match "\\`\\([^ ]+\\) \\([sj]\\) \\(.+\\)\\'" line))
          (error "Malformed request")
        (let* ((name (match-string 1 line))
               (kind (match-string 2 line))
               (file (match-string 3 line))
               (function (or (cdr (assoc name quicksand-worker--functions))
                             (error "Unknown function: %s" name))))
          (json-serialize
           (vector "ok" (funcall function
                                 (quicksand-worker--argument kind file))))))
    (error (json-serialize (vector "error" (error-message-string err))))))

(defun quicksand-worker-main (functions)
  "Answer the requests on standard input until it is closed.
FUNCTIONS is an alist of the names of the functions that can be called
to the functions.  Their values must be suitable for `json-serialize'."
  (setq quicksand-worker--functions functions)
  (let (line)
    (while (setq line (condition-case nil
                          ;; Do not keep the requests in a history.
                          (read-string "" nil t)
                        (end-of-file nil)))
      ;; Unlike `princ', this writes the bytes as they are.
      (send-string-to-terminal
       (concat (quicksand-worker--answer line) "\n")))))

(provide 'quicksand-worker)
;;; quicksand-worker.el ends here
