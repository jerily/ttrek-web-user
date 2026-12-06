# Public configuration and navigation helpers, without account services.
package require ttrek-web-core 0.2.19
namespace eval ::ttrek::web::user {}

# Normalize the public mount settings before opening providers or registering routes.
proc ::ttrek::web::user::flow_settings {settings} {
    set flows {}
    foreach item [split [dict getdef $settings enabled_flows password-login] ,] {
        set flow [string trim $item]
        if {$flow ni {email-login google password-login} || $flow in $flows} {
            error "enabled_flows requires distinct values from email-login, google, password-login; got '$flow'"
        }
        lappend flows $flow
    }
    if {![llength $flows]} {error "enabled_flows requires at least one sign-in method"}
    set default [dict getdef $settings default_flow [lindex $flows 0]]
    if {$default ni $flows} {error "default_flow '$default' must be in enabled_flows"}
    dict create enabled_flows [join $flows ,] default_flow $default
}

# The mount resolves provider availability once. Public configuration retains the requested list.
proc ::ttrek::web::user::flow_enabled {config flow} {
    expr {$flow in [dict get $config -flows]}
}

# Evaluate only concrete requests. Generate the possible namespace grants from
# the requested name so stored values never act as arbitrary glob patterns.
proc ::ttrek::web::user::permission_granted {grants permission} {
    if {![regexp {^[a-z][a-z0-9_.:-]{0,127}$} $permission]} {
        throw {TTREK DATA 422} "Expected a specific permission name."
    }
    if {"*" in $grants || $permission in $grants} {return 1}
    set dot [string first . $permission]
    while {$dot >= 0 && $dot < [string length $permission] - 1} {
        if {"[string range $permission 0 $dot]*" in $grants} {return 1}
        set dot [string first . $permission [expr {$dot + 1}]]
    }
    return 0
}

proc ::ttrek::web::user::access_config {groups permissions} {
    set result [dict create groups {} permissions {}]
    dict for {group addresses} $groups {
        if {![regexp {^[a-z][a-z0-9_-]{0,63}$} $group]} {error "invalid group name: $group"}
        set members {}
        foreach address [split $addresses ,] {
            if {[string trim $address] eq {}} {continue}
            lappend members [email $address]
        }
        dict set result groups $group [lsort -unique $members]
    }
    dict for {group names} $permissions {
        if {![dict exists $result groups $group]} {error "permissions refer to an undefined group: $group"}
        set grants {}
        foreach name [split $names ,] {
            set name [string trim $name]
            if {$name eq {}} {continue}
            if {$name ne "*" && ([string length $name] > 128 || ![regexp {^[a-z][a-z0-9_.:-]*(?:\.\*)?$} $name])} {error "invalid permission: $name"}
            lappend grants $name
        }
        dict set result permissions $group [lsort -unique $grants]
    }
    return $result
}
# Normalize and validate an email address.
proc ::ttrek::web::user::email {value} {
    set value [string tolower [string trim $value]]
    if {[string length $value] > 254 || ![regexp {^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$} $value]} {
        fail_message 400 invalid_email
    }
    return $value
}

# Return a structured account HTTP error.
proc ::ttrek::web::user::fail {status message} {return -code error -errorcode [list WEB USER $status] $message}

source [file join [file dirname [info script]] copy.tcl]
source [file join [file dirname [info script]] navigation.tcl]
package provide ttrek-web-user::config 2.3
