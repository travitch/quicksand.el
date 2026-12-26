;;; quicksand-seccomp.el --- Compile system call filters for seccomp  -*- lexical-binding: t; -*-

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

;; Filters of system calls for Linux's seccomp, as bubblewrap's option
;; --seccomp reads them: the instructions of a classic BPF program, 8
;; bytes each.  The kernel runs it before each system call, on the
;; call's number and arguments (but not on memory they point to), and
;; does what the program returns.
;;
;; `quicksand-seccomp-filter' makes one from a policy and groups of
;; system calls:
;;
;; - (allow-except ITEM...) allows everything but the ITEMs.  Programs
;;   keep working when they, or their libraries, use new system calls.
;; - (deny-except ITEM...) allows nothing but the ITEMs.
;;
;; An ITEM is the name of a group in `quicksand-seccomp-groups', or a
;; rule (CALL CONDITION...) as described there.
;;
;; Calls not allowed fail; they do not kill the program.  Those that
;; programs do without on old kernels, and all others not allowed by
;; `deny-except', fail as if the kernel did not have them (ENOSYS), so
;; that programs fall back on others.

;;; Code:

(require 'cl-lib)

(defconst quicksand-seccomp--architectures
  ;; Values of AUDIT_ARCH_* in linux/audit.h.
  '((x86_64 #xc000003e 1)
    (aarch64 #xc00000b7 2)
    (riscv64 #xc00000f3 2))
  "The architectures supported, all of them little-endian and 64-bit.
Each is (NAME AUDIT-ARCH COLUMN), COLUMN being that of its numbers
in `quicksand-seccomp--calls'.")

(defconst quicksand-seccomp--calls
  '((read 0 63) (write 1 64) (open 2) (close 3 57) (stat 4) (fstat 5 80)
    (lstat 6) (poll 7) (lseek 8 62) (mmap 9 222) (mprotect 10 226)
    (munmap 11 215) (brk 12 214) (rt_sigaction 13 134)
    (rt_sigprocmask 14 135) (rt_sigreturn 15 139) (ioctl 16 29)
    (pread64 17 67) (readv 19 65) (writev 20 66) (access 21) (pipe 22)
    (select 23) (sched_yield 24 124) (mremap 25 216) (madvise 28 233)
    (dup 32 23) (dup2 33) (nanosleep 35 101) (getpid 39 172) (socket 41 198)
    (connect 42 203) (accept 43 202) (sendto 44 206) (recvfrom 45 207)
    (sendmsg 46 211) (recvmsg 47 212) (shutdown 48 210) (bind 49 200)
    (listen 50 201) (getsockname 51 204) (getpeername 52 205)
    (socketpair 53 199) (setsockopt 54 208) (getsockopt 55 209)
    (clone 56 220) (fork 57) (vfork 58) (execve 59 221) (exit 60 93)
    (wait4 61 260) (kill 62 129) (uname 63 160) (fcntl 72 25) (getdents 78)
    (getcwd 79 17) (readlink 89) (umask 95 166) (gettimeofday 96 169)
    (getrlimit 97 163) (getrusage 98 165) (sysinfo 99 179) (times 100 153)
    (ptrace 101 117) (getuid 102 174) (syslog 103 116) (getgid 104 176)
    (geteuid 107 175) (getegid 108 177) (getppid 110 173) (getpgrp 111)
    (sigaltstack 131 132) (uselib 134) (personality 135 92) (ustat 136)
    (statfs 137 43) (fstatfs 138 44) (sysfs 139) (sched_getparam 143 121)
    (sched_getscheduler 145 120) (vhangup 153 58) (modify_ldt 154)
    (pivot_root 155 41) (_sysctl 156) (prctl 157 167) (arch_prctl 158)
    (adjtimex 159 171) (chroot 161 51) (acct 163 89) (settimeofday 164 170)
    (mount 165 40) (umount2 166 39) (swapon 167 224) (swapoff 168 225)
    (reboot 169 142) (sethostname 170 161) (setdomainname 171 162)
    (iopl 172) (ioperm 173) (init_module 175 105) (delete_module 176 106)
    (quotactl 179 60) (nfsservctl 180 42) (gettid 186 178) (tkill 200 130)
    (time 201) (futex 202 98) (sched_getaffinity 204 123)
    (lookup_dcookie 212 18) (getdents64 217 61) (set_tid_address 218 96)
    (restart_syscall 219 128) (timer_create 222 107) (timer_settime 223 110)
    (timer_gettime 224 108) (timer_delete 226 111) (clock_settime 227 112)
    (clock_gettime 228 113) (clock_getres 229 114) (clock_nanosleep 230 115)
    (exit_group 231 94) (tgkill 234 131) (mbind 237 235)
    (set_mempolicy 238 237) (kexec_load 246 104) (waitid 247 95)
    (add_key 248 217) (request_key 249 218) (keyctl 250 219)
    (migrate_pages 256 238) (openat 257 56) (newfstatat 262 79)
    (readlinkat 267 78) (faccessat 269 48) (pselect6 270 72) (ppoll 271 73)
    (unshare 272 97) (set_robust_list 273 99) (move_pages 279 239)
    (timerfd_create 283 85) (eventfd 284) (timerfd_settime 286 86)
    (accept4 288 242) (eventfd2 290 19) (dup3 292 24) (pipe2 293 59)
    (perf_event_open 298 241) (recvmmsg 299 243) (fanotify_init 300 262)
    (prlimit64 302 261) (name_to_handle_at 303 264)
    (open_by_handle_at 304 265) (clock_adjtime 305 266) (sendmmsg 307 269)
    (setns 308 268) (process_vm_readv 310 270) (process_vm_writev 311 271)
    (kcmp 312 272) (finit_module 313 273) (seccomp 317 277)
    (getrandom 318 278) (kexec_file_load 320 294) (bpf 321 280)
    (execveat 322 281) (userfaultfd 323 282) (statx 332 291) (rseq 334 293)
    (io_uring_setup 425 425) (io_uring_enter 426 426)
    (io_uring_register 427 427) (open_tree 428 428) (move_mount 429 429)
    (fsopen 430 430) (fsconfig 431 431) (fsmount 432 432) (fspick 433 433)
    (pidfd_open 434 434) (clone3 435 435) (pidfd_getfd 438 438)
    (faccessat2 439 439) (process_madvise 440 440) (mount_setattr 442 442)
    (quotactl_fd 443 443) (set_mempolicy_home_node 450 450)
    (open_tree_attr 467 467)
    (chdir 80 49) (fchdir 81 50) (setpgid 109 154) (setsid 112 157)
    (getpgid 121 155) (getsid 124 156))
  "System calls: (NAME X86-64 OTHERS).
OTHERS is the number on architectures that use the kernel's generic
table; it is missing if they do not have the call.")

(defconst quicksand-seccomp--errors
  '((EPERM . 1) (ENOSYS . 38) (EAFNOSUPPORT . 97))
  "Numbers of the errors that rules can name.")

(defconst quicksand-seccomp-groups
  '(;; Dangerous or rarely needed: mostly for `allow-except'.
    (kernel
     "Change or inspect the running kernel, or use its obsolete parts."
     (init_module) (finit_module) (delete_module) (kexec_load)
     (kexec_file_load) (reboot) (swapon) (swapoff) (acct) (quotactl)
     (quotactl_fd) (syslog) (settimeofday) (clock_settime) (adjtimex)
     (clock_adjtime) (sethostname) (setdomainname) (vhangup)
     (open_by_handle_at) (name_to_handle_at) (fanotify_init)
     (iopl) (ioperm) (modify_ldt) (uselib) (ustat) (sysfs) (_sysctl)
     (nfsservctl) (lookup_dcookie)
     ;; Other than querying the personality.
     (personality (0 not-in 0 #xffffffff)))
    (keyring
     "Use the kernel's keyrings, which sandboxes do not separate."
     (add_key) (request_key) (keyctl))
    (mount
     "Change the file systems mounted."
     (mount) (umount2) (pivot_root) (chroot)
     (open_tree ENOSYS) (open_tree_attr ENOSYS) (move_mount ENOSYS)
     (fsopen ENOSYS) (fsconfig ENOSYS) (fsmount ENOSYS) (fspick ENOSYS)
     (mount_setattr ENOSYS))
    (namespaces
     "Create or enter namespaces, as sandboxes in the sandbox do."
     (unshare) (setns)
     ;; CLONE_NEW*.
     (clone (0 any-bits #x7e020000))
     ;; Its flags are in memory, so that they cannot be checked.  The C
     ;; library then uses clone.
     (clone3 ENOSYS))
    (tracing
     "Trace the kernel, or run code in it."
     (bpf) (perf_event_open) (userfaultfd))
    (debug
     "Inspect and control other processes, as debuggers do."
     (ptrace) (process_vm_readv) (process_vm_writev) (process_madvise)
     (pidfd_getfd) (kcmp))
    (io-uring
     "Use io_uring, whose operations no filter sees."
     (io_uring_setup ENOSYS) (io_uring_enter ENOSYS)
     (io_uring_register ENOSYS))
    (numa
     "Control on which nodes memory is."
     (mbind) (set_mempolicy) (set_mempolicy_home_node) (move_pages)
     (migrate_pages))
    (terminal-input
     "Type into the terminal: TIOCSTI, TIOCLINUX."
     (ioctl (1 in #x5412 #x541c)))
    (rare-sockets
     "Create sockets other than Unix, IPv4, IPv6 and netlink ones."
     (socket EAFNOSUPPORT (0 not-in 1 2 10 16)))
    (sockets
     "Create and use sockets of any kind, connected ones included."
     (socket) (socketpair) (connect) (bind) (listen) (accept) (accept4)
     (shutdown) (getsockname) (getpeername) (setsockopt) (getsockopt)
     (sendto) (sendmsg) (sendmmsg) (recvfrom) (recvmsg) (recvmmsg))
    (unix-client
     "Connect to Unix sockets, and use the connections."
     (socket (0 in 1)) (socketpair (0 in 1)) (connect) (shutdown)
     (getsockname) (getpeername) (setsockopt) (getsockopt)
     (sendto) (sendmsg) (sendmmsg) (recvfrom) (recvmsg) (recvmmsg))
    (processes
     "Create processes and run programs."
     (fork) (vfork) (clone (0 no-bits #x7e030000)) (execve) (execveat))
    (signals
     "Send signals, and make groups of processes to send them to."
     (kill) (tkill) (tgkill) (pidfd_open) (setpgid) (getpgid) (setsid)
     (getsid))
    (writable-code
     "Make memory executable that is, or was, writable."
     (mmap (2 bits #x6 #x6)) (mmap (2 any-bits #x4) (3 any-bits #x20))
     (mprotect (2 any-bits #x4)))
    ;; What harmless programs need: for `deny-except'.
    (start
     "Start a program, once the filter is installed."
     (execve) (arch_prctl (0 in #x1002)) (set_tid_address)
     (set_robust_list) (rseq)
     ;; PR_SET_NAME, PR_GET_NAME and PR_CAPBSET_READ.
     (prctl (0 in 15 16 23)))
    (basic
     "Run, end, wait, and handle signals received."
     (exit) (exit_group) (restart_syscall) (rt_sigaction)
     (rt_sigprocmask) (rt_sigreturn) (sigaltstack) (futex) (sched_yield)
     (wait4) (waitid) (nanosleep) (clock_nanosleep) (getrandom))
    (memory
     "Allocate memory and load libraries, but not make data executable."
     (brk) (munmap) (mremap) (madvise)
     (mmap (2 no-bits #x4))
     ;; Code: from files, and never writable.
     (mmap (2 no-bits #x2) (3 no-bits #x20))
     (mprotect (2 no-bits #x4)))
    (information
     "Ask about the process, the time and the system."
     (getpid) (gettid) (getppid) (getpgrp) (getuid) (geteuid) (getgid)
     (getegid) (uname) (sysinfo) (getrlimit) (getrusage) (times)
     (prlimit64 (2 null)) (sched_getaffinity) (sched_getparam)
     (sched_getscheduler) (time) (gettimeofday) (clock_gettime)
     (clock_getres))
    (read-files
     "Find, open and read files, but not create or write them."
     (access) (faccessat) (faccessat2) (stat) (lstat) (newfstatat)
     (statx) (statfs) (fstatfs) (readlink) (readlinkat) (getcwd)
     (chdir) (fchdir)
     (getdents) (getdents64)
     ;; None of O_WRONLY, O_RDWR, O_CREAT, O_TRUNC and O_APPEND.
     (open (1 no-bits #o3103)) (openat (2 no-bits #o3103)))
    (descriptors
     "Use the open files, and wait for them."
     (read) (readv) (pread64) (write) (writev) (close) (fstat) (lseek)
     (dup) (dup2) (dup3) (pipe) (pipe2) (umask)
     ;; F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL and F_DUPFD_CLOEXEC.
     (fcntl (1 in 0 1 2 3 4 1030))
     ;; TCGETS, TCGETS2, TIOCGPGRP, TIOCGWINSZ and FIONREAD.
     (ioctl (1 in #x5401 #x802c542a #x540f #x5413 #x541b))
     (poll) (ppoll) (select) (pselect6) (eventfd) (eventfd2))
    (timers
     "Use timers."
     (timer_create) (timer_settime) (timer_gettime) (timer_delete)
     (timerfd_create) (timerfd_settime))
    (threads
     "Create threads."
     ;; CLONE_THREAD, but none of CLONE_NEW*.
     (clone (0 any-bits #x10000) (0 no-bits #x7e020000))))
  "Groups of system calls: (NAME DESCRIPTION RULE...).
A RULE is (CALL [ERROR] CONDITION...).  CALL is a name in
`quicksand-seccomp--calls', or a number.  ERROR is what the call fails
with if a policy denies the group: EPERM by default.  A CONDITION
is (ARGUMENT TEST NUMBER...) with the index of an argument; the rule
applies to calls that meet all of them.  Tests look at the lower 32
bits:

- (N in VALUE...), (N not-in VALUE...): it is one, or none, of these.
- (N any-bits MASK), (N no-bits MASK): any, or none, of the bits is set.
- (N bits MASK VALUE): the bits in MASK are those of VALUE.
- (N null): all 64 bits are zero.")

(defun quicksand-seccomp-architecture ()
  "Return the architecture of this Emacs if there are filters for it."
  (let ((name (car (split-string system-configuration "-"))))
    (car (assq (intern (if (equal name "arm64") "aarch64" name))
               quicksand-seccomp--architectures))))

(defun quicksand-seccomp--number (call architecture)
  "Return the number of CALL on ARCHITECTURE, or nil if it has none."
  (if (natnump call)
      call
    (nth (nth 2 (assq architecture quicksand-seccomp--architectures))
         (or (assq call quicksand-seccomp--calls)
             (error "Unknown system call `%s'; use its number" call)))))

(defun quicksand-seccomp--rules (items)
  "Return the rules of ITEMS, each a rule or the name of a group."
  (cl-loop for item in items
           append (if (consp item)
                      (list item)
                    (cddr (or (assq item quicksand-seccomp-groups)
                              (error "Unknown group of system calls `%s'"
                                     item))))))

;; Instructions are (CODE K [IF-TRUE IF-FALSE]) here; the last two say
;; how many instructions to skip, or `next' for the rest of the rule.

(defconst quicksand-seccomp--load #x20 "Code to load the word at K.")
(defconst quicksand-seccomp--and #x54 "Code to mask the word with K.")
(defconst quicksand-seccomp--equal #x15 "Code to compare the word with K.")
(defconst quicksand-seccomp--at-least #x35 "Code to check that it is K or more.")
(defconst quicksand-seccomp--any-bit #x45 "Code to test the bits of K.")
(defconst quicksand-seccomp--return #x06 "Code to end with the action K.")

(defconst quicksand-seccomp--allow #x7fff0000 "The action to allow a call.")

(defun quicksand-seccomp--fail (name)
  "Return the action to fail with the error NAME."
  (logior #x50000 (or (alist-get name quicksand-seccomp--errors)
                      (error "Unknown error `%s'" name))))

(defun quicksand-seccomp--condition (condition)
  "Return the instructions going on if CONDITION holds, or to `next'."
  (pcase-let* ((`(,argument ,test . ,values) condition)
               (offset (if (and (natnump argument) (< argument 6))
                           ;; After the number, architecture and address.
                           (+ 16 (* 8 argument))
                         (error "Invalid condition: %S" condition)))
               (load (list quicksand-seccomp--load offset)))
    (unless (cl-every (lambda (value) (and (natnump value) (<= value #xffffffff)))
                      values)
      (error "Invalid condition: %S" condition))
    (cons
     load
     (pcase (cons test values)
       (`(in . ,(pred consp))
        (cl-loop for (value . more) on values
                 collect (list quicksand-seccomp--equal value
                               (length more) (if more 0 'next))))
       (`(not-in . ,(pred consp))
        (cl-loop for value in values
                 collect (list quicksand-seccomp--equal value 'next 0)))
       (`(any-bits ,mask)
        `((,quicksand-seccomp--any-bit ,mask 0 next)))
       (`(no-bits ,mask)
        `((,quicksand-seccomp--any-bit ,mask next 0)))
       (`(bits ,mask ,value)
        `((,quicksand-seccomp--and ,mask)
          (,quicksand-seccomp--equal ,value 0 next)))
       (`(null)
        `((,quicksand-seccomp--equal 0 0 next)
          (,quicksand-seccomp--load ,(+ 4 offset))
          (,quicksand-seccomp--equal 0 0 next)))
       (_ (error "Invalid condition: %S" condition))))))

(defun quicksand-seccomp--rule (rule allow architecture)
  "Return the instructions for RULE on ARCHITECTURE.
They end the filter if it applies: the call is allowed if ALLOW is
non-nil, and fails otherwise."
  (when-let* ((number (quicksand-seccomp--number (car rule) architecture)))
    (let* ((error (and (cadr rule) (symbolp (cadr rule)) (cadr rule)))
           (code `((,quicksand-seccomp--load 0)
                   (,quicksand-seccomp--equal ,number 0 next)
                   ,@(mapcan #'quicksand-seccomp--condition
                             (if error (cddr rule) (cdr rule)))
                   (,quicksand-seccomp--return
                    ,(if allow quicksand-seccomp--allow
                       (quicksand-seccomp--fail (or error 'EPERM))))))
           (rest (length code)))
      (cl-loop for (code k . jumps) in code
               do (cl-decf rest)
               collect `(,code ,k ,@(cl-substitute rest 'next jumps))))))

(defun quicksand-seccomp--instructions (policy exceptions architecture)
  "Return the filter for POLICY and EXCEPTIONS on ARCHITECTURE as a list.
See `quicksand-seccomp-filter'."
  (pcase-let* ((`(,audit . ,_)
                (or (alist-get architecture quicksand-seccomp--architectures)
                    (error "No system call filters for %s" architecture)))
               (no-call (list quicksand-seccomp--return
                              (quicksand-seccomp--fail 'ENOSYS)))
               (`(,default ,allowed ,denied)
                (pcase policy
                  (`(allow-except . ,items)
                   (list (list quicksand-seccomp--return
                               quicksand-seccomp--allow)
                         (cl-remove-if-not #'consp exceptions)
                         (cl-set-difference items exceptions :test #'equal)))
                  (`(deny-except . ,items)
                   (list no-call (append items exceptions) nil))
                  (_ (error "Invalid system call policy: %S" policy)))))
    ;; Report unknown groups even where they have no effect.
    (quicksand-seccomp--rules exceptions)
    (append
     ;; Numbers mean something else in calls of 32-bit programs, for
     ;; which the architecture differs, or on x86-64 (x32) the number is
     ;; large.
     `((,quicksand-seccomp--load 4)
       (,quicksand-seccomp--equal ,audit 1 0)
       ,no-call
       (,quicksand-seccomp--load 0)
       (,quicksand-seccomp--at-least #x40000000 0 1)
       ,no-call)
     (cl-loop for (rules allow) in `((,(quicksand-seccomp--rules allowed) t)
                                     (,(quicksand-seccomp--rules denied) nil))
              append (cl-loop for rule in rules
                              append (quicksand-seccomp--rule
                                      rule allow architecture)))
     (list default))))

(defun quicksand-seccomp-filter (policy &optional exceptions architecture)
  "Return the filter for POLICY as a unibyte string.
POLICY is (allow-except ITEM...) or (deny-except ITEM...), where an ITEM
is the name of a group in `quicksand-seccomp-groups' or a rule like
those there.  EXCEPTIONS are more ITEMs to allow: added to those of
`deny-except', removed from those of `allow-except'.  ARCHITECTURE is by
default that of this Emacs."
  (mapconcat
   (lambda (instruction)
     (pcase-let ((`(,code ,k ,if-true ,if-false) instruction))
       (unibyte-string code 0 (or if-true 0) (or if-false 0)
                       (logand k #xff) (logand (ash k -8) #xff)
                       (logand (ash k -16) #xff) (logand (ash k -24) #xff))))
   (quicksand-seccomp--instructions
    policy exceptions (or architecture (quicksand-seccomp-architecture)))
   ""))

(provide 'quicksand-seccomp)
;;; quicksand-seccomp.el ends here
