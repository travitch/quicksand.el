;; -*- mode: eask; lexical-binding: t -*-

(package "quicksand"
         "0.1.0"
         "Run programs and Emacs Lisp in a sandbox")

(website-url "https://github.com/travitch/quicksand.el")
(keywords "processes" "tools")

(package-file "quicksand.el")

(files "quicksand*.el")

(script "test" "eask test ert test/*-test.el")

(source "gnu")

(load-paths "test")

(depends-on "emacs" "30.1")

(development
 (depends-on "package-lint"))
