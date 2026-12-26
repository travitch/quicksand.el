;;; quicksand-test-functions.el --- Functions called in tests' workers  -*- lexical-binding: t; -*-

;;; Commentary:

;; Loaded by the sandboxed Emacs of quicksand-elisp-test.el: it may only
;; require what comes with Emacs.

;;; Code:

(defun quicksand-test-functions-parse-html (html)
  "Return the DOM of the string HTML as a flat vector.
An element is its number of children, its tag, its number of
attributes, their names and values, then its children; text is a
string.  JSON nested like the DOM would be too deep to serialize."
  (let ((stack (with-temp-buffer
                 (insert html)
                 (goto-char (point-min))
                 ;; Bytes that are not UTF-8, and lone surrogates, have
                 ;; no JSON representation.
                 (while (re-search-forward
                         (rx (any (#xd800 . #xdfff) (#x3fff80 . #x3fffff)))
                         nil t)
                   (replace-match "\N{REPLACEMENT CHARACTER}" t t))
                 (list (libxml-parse-html-region (point-min) (point-max)))))
        (tokens nil))
    (while stack
      (let ((node (pop stack)))
        (cond
         ((stringp node) (push node tokens))
         ((consp node)
          (push (length (cddr node)) tokens)
          (push (symbol-name (car node)) tokens)
          (push (length (cadr node)) tokens)
          (pcase-dolist (`(,name . ,value) (cadr node))
            (push (symbol-name name) tokens)
            (push value tokens))
          (setq stack (append (cddr node) stack))))))
    (vconcat (nreverse tokens))))

(defun quicksand-test-functions-sum (numbers)
  "Return the sum of NUMBERS, a vector, and their count, as a plist."
  (list :sum (apply #'+ (append numbers nil)) :count (length numbers)))

(defun quicksand-test-functions-try (forms)
  "Return which of FORMS, a string, evaluate to non-nil without errors.
Each element of the vector returned is t or :false."
  (vconcat (mapcar (lambda (form)
                     (if (condition-case nil (eval form t) (error nil))
                         t
                       :false))
                   (car (read-from-string forms)))))

(provide 'quicksand-test-functions)
;;; quicksand-test-functions.el ends here
