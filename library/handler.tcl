package require ttrek-web-user::config 2.3
namespace eval ::ttrek::web::user {}

proc ::ttrek::web::user::safe_interp_accounts {prefix context operation args} {
    # Older hosts bind only the Google availability callback.
    set enabled $context
    set grants {}
    set writer {}
    if {[dict exists $context google_login]} {
        set enabled [dict get $context google_login]
        set grants [dict get $context permissions]
        set writer [dict get $context membership]
    }
    switch -- $operation {
        public_display_names {
            if {![dict exists $context public_profile]} {
                return -code error -errorcode {TTREK DATA 403} "A signed-in public profile lookup is required."
            }
            if {[llength $args] != 1 || [llength [lindex $args 0]] > 100} {
                return -code error -errorcode {TTREK DATA 422} "Expected a list of up to 100 account IDs."
            }
            set names {}
            foreach uid [lsort -unique [lindex $args 0]] {
                dict set names $uid [dict get [{*}[dict get $context public_profile] $uid] display_name]
            }
            return $names
        }
        has_permission {
            if {[llength $args] != 1} {
                return -code error -errorcode {TTREK DATA 422} "Expected a permission name."
            }
            return [permission_granted $grants [lindex $args 0]]
        }
        add_group_member - remove_group_member {
            if {$writer eq {} || ![permission_granted $grants groups.manage]} {
                return -code error -errorcode {TTREK DATA 403} "Group changes require groups.manage and a same-origin POST on the current app."
            }
            lassign $args group uid
            if {[llength $args] != 2 || ![regexp {^[a-z][a-z0-9_-]{0,63}$} $group] || $uid eq {}} {
                return -code error -errorcode {TTREK DATA 422} "Expected a group name and a user ID."
            }
            if {$group eq "admin"} {return -code error -errorcode {TTREK DATA 403} "The admin group is configured in etc/config.ini."}
            return [{*}$writer $operation $group $uid]
        }
        google_login {
            if {[llength $args] != 1} {return -code error -errorcode {TTREK DATA 422} "Expected a local return path."}
            set returnTo [lindex $args 0]
        }
        default {return -code error -errorcode {TTREK DATA 400} "Unknown accounts operation."}
    }
    package require ttrek-web-user
    if {[::ttrek::web::user::safe_return_to $returnTo] eq {}} {return -code error -errorcode {TTREK DATA 422} "Expected a local return path."}
    set url {}
    set available [{*}$enabled]
    if {$available} {set url [::ttrek::web::user::flow_url $prefix login google $returnTo]}
    return [dict create enabled $available login_url $url]
}

package provide ttrek-web-user::handler 1.4
