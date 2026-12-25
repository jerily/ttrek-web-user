#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Keep post-login destinations on this site, including their query and fragment.
proc ::ttrek::web::user::safe_return_to {value} {
    if {[string length $value] > 4096 || [regexp {[\x00-\x20\x7f\\]} $value]} {return {}}
    set path [lindex [split $value ?#] 0]
    # Decode the path for validation as well: encoded separators cannot hide an authority.
    if {[catch {::ttrek::web::core::decode $path} path] || [regexp {[%\x00-\x20\x7f\\]} $path] ||
        ![string match /* $path] || [string match //* $path]} {return {}}
    return $value
}

# Preserve the original GET destination without carrying submitted form data.
proc ::ttrek::web::user::request_target {request} {
    set target [dict get $request path]
    if {[dict exists $request queryString] && [dict get $request queryString] ne {}} {
        append target ?[dict get $request queryString]
    }
    safe_return_to $target
}

# Preserve repeated parameters so callers can reject ambiguous destinations and methods.
proc ::ttrek::web::user::query_values {request name} {
    set values {}
    foreach pair [split [dict getdef $request queryString {}] &] {
        set at [string first = $pair]
        if {$at < 0} {set at [string length $pair]}
        if {[::ttrek::web::core::decode [string range $pair 0 [expr {$at - 1}]]] eq $name} {
            lappend values [::ttrek::web::core::decode [string range $pair [expr {$at + 1}] end]]
        }
    }
    return $values
}

proc ::ttrek::web::user::requested_return_to {request} {
    set values [query_values $request return_to]
    if {[llength $values] == 1} {return [safe_return_to [lindex $values 0]]}
    return {}
}

# Keep the password signup/sign-in intent when switching from a shared entry form.
proc ::ttrek::web::user::entry_view {intent flow} {
    switch -- $flow {
        password-login {return $intent}
        email-login - google {return $flow}
        default {return unavailable}
    }
}
proc ::ttrek::web::user::flow_url {prefix intent flow target} {
    set query [return_query $target]
    if {$query ne {}} {append query &} else {set query ?}
    return $prefix/$intent${query}flow=$flow
}

# Share the destination between login, registration, verification and MFA forms.
proc ::ttrek::web::user::return_query {target} {
    set target [safe_return_to $target]
    if {$target eq {}} {return {}}
    return ?return_to=[uri_component $target]
}

proc ::ttrek::web::user::redirect {location {status 302}} {
    set result [::ttrek::web::core::response $status {}]
    dict set result headers Location $location
    return $result
}

# Hosts can use this for other pages that require authentication too.
proc ::ttrek::web::user::sign_in_redirect {config request} {
    redirect [dict get $config -prefix]/login[return_query [request_target $request]]
}

proc ::ttrek::web::user::uri_component {text} {
    package require twebserver 1.47.60
    ::twebserver::encode_uri_component $text
}
