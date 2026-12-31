package require -exact ttrek-web-user::manifest 3.0.11
package require ttrek-web-user::config 2.3
package require ttrek-web-user::request
#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Load the account package and its storage dependencies.
package require Tcl
package require ttrek-web-i18n 0.2.0
package require tpersist 0.1.17
namespace eval ::ttrek::web::user {
    variable root [file dirname [file dirname [info script]]]
    foreach name {tpathexp tjson tink tsession twebserver ksuid topenapi} {
        package require $name
    }
    namespace import ::tpersist::db_*
    foreach module {storage settings permissions validation crypto profiles sessions captcha email registrations maintenance migrate-user-ids service email-login http admin groups widgets oauth mount} {
        source [file join $root library $module.tcl]
    }
    unset name module
}
package provide ttrek-web-user 3.0.11
