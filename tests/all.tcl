#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

package require tcltest
# Load the optional MySQL client before Tink loads its crypto libraries.
if {[info exists ::env(WEB_USER_TEST_MYSQL)]} {package require tpersist-mysql}
set packageRoot [file dirname [file dirname [file normalize [info script]]]]
lappend auto_path $packageRoot
# Exercise this checkout even when the same version is already installed.
source [file join $packageRoot library ttrek-web-user.tcl]
::tcltest::configure -singleproc true -testdir [file dirname [info script]] {*}$argv
exit [::tcltest::runAllTests]
