EASK ?= eask

UNIT_TESTS = $(wildcard test/*-test.el)

.PHONY: all deps compile test lint checkdoc package-lint clean

all: compile lint test

# Installs package-lint (a development dependency) into .eask/.
deps:
	$(EASK) install-deps --dev

compile:
	$(EASK) compile --strict

# Tests that confine programs are skipped if there is no sandbox that
# works here.
test: compile
	$(EASK) test ert $(UNIT_TESTS)

lint: checkdoc package-lint

checkdoc:
	$(EASK) lint checkdoc --strict

package-lint:
	$(EASK) lint package

clean:
	$(EASK) clean elc
	rm -f test/*.elc
