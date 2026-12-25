#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

proc ::ttrek::web::user::display_name_required {store view} {
    expr {$view eq "profile" && [property $store require_profile_name] && ![property $store collect_names]}
}

# Names are collected only when enabled by the host. Keep Unicode and punctuation.
proc ::ttrek::web::user::name_fields {store fields {requireName false}} {
    set names {}
    set required {}
    if {[property $store collect_names]} {lappend required first_name last_name}
    if {[property $store collect_display_name]} {lappend required display_name}
    foreach key $required {
        if {$key eq "display_name" && (!$requireName || [property $store collect_names]) &&
            [string trim [dict getdef $fields $key {}]] eq {}} {dict set names $key {}; continue}
        if {![dict exists $fields $key]} {fail_message 400 profile_names_required}
        set maximum [expr {$key eq "display_name" ? 80 : 100}]
        set value [string trim [dict get $fields $key]]
        if {$value eq {} || [string length $value] > $maximum || [regexp {[\x00-\x1f\x7f]} $value]} {
            fail_message 400 profile_name_constraints [list %count% $maximum]
        }
        dict set names $key $value
    }
    if {$requireName && ![dict size $names]} {fail_message 400 profile_names_required}
    return $names
}

# Check actual profile fields, never a public label such as "Member".
proc ::ttrek::web::user::profile_name_complete {store uid} {
    set names [profile_names $store $uid]
    try {
        name_fields $store $names true
    } trap {WEB USER 400} {} {return false}
    return true
}

# Keep private profile fields in the account form. Only the authenticated
# session that requested confirmation can resume its pending action.
proc ::ttrek::web::user::request_profile_confirmation {store token uid target data} {
    set row [session $store $token]
    if {[dict getdef $row kind {}] ne "auth" || [dict get $row uid] ne $uid || [safe_return_to $target] eq {}} {
        throw {TTREK DATA 403} "Sign in to confirm your profile."
    }
    set pending [dict create target $target data $data confirmed 0]
    if {[::tsession::sql::update [dict get $store -sessions] [dict get $row id] [dict create profile_confirmation $pending]] != 1} {
        throw {TTREK DATA 409} "Reload the form and try again."
    }
}

# Called only after a successful profile save, in the same transaction.
proc ::ttrek::web::user::confirm_profile {store row target} {
    if {$target eq {} || [dict getdef $row profile_confirmation target {}] ne $target} {return}
    set pending [dict get $row profile_confirmation]
    dict set pending confirmed 1
    if {[::tsession::sql::update [dict get $store -sessions] [dict get $row id] [dict create profile_confirmation $pending]] != 1} {
        fail_message 409 account_changed_retry_the_request
    }
}

proc ::ttrek::web::user::confirmed_profile_data {store token uid target} {
    set row [session $store $token]
    set pending [dict getdef $row profile_confirmation {}]
    if {[dict getdef $row kind {}] ne "auth" || [dict get $row uid] ne $uid ||
        ![dict getdef $pending confirmed 0] || [dict get $pending target] ne $target ||
        ![profile_name_complete $store $uid]} {return {}}
    return [dict get $pending data]
}

# Called in the user's transaction after registration or a successful user CAS.
proc ::ttrek::web::user::save_profile {store uid names} {
    if {$names eq {}} {return}
    set encrypted {}
    dict for {key value} $names {
        dict set encrypted $key [expr {$value eq {} ? {} : [seal $store $value [list profile $uid $key]]}]
    }
    if {[one $store web_user_profiles [dict create id $uid]] eq {}} {
        insert $store web_user_profiles [dict merge [dict create id $uid first_name {} last_name {} display_name {}] $encrypted]
    } else {
        update $store web_user_profiles [dict create id $uid] $encrypted
    }
}

# Full names are available only through the authenticated account API.
proc ::ttrek::web::user::profile_names {store uid} {
    if {[request_get [list profile_names $store $uid] names]} {return $names}
    set row [one $store web_user_profiles [dict create id $uid]]
    profile_decode $store $uid $row
}

proc ::ttrek::web::user::profile_decode {store uid row} {
    set names [dict create first_name {} last_name {} display_name {}]
    if {$row ne {}} {
        foreach key {first_name last_name display_name} {
            if {[dict get $row $key] ne {}} {dict set names $key [unseal $store [dict get $row $key] [list profile $uid $key]]}
        }
    }
    request_put [list profile_names $store $uid] $names
}

# Public consumers receive a display name and handle, never email or surname.
proc ::ttrek::web::user::public_profile {store uid {fallback {}}} {
    if {$fallback eq {}} {set fallback [lindex [dict get [bundled_copy user_account] member] 1]}
    set displayName $fallback
    set username {}
    if {$uid ne {}} {
        set user [user_by_id $store $uid]
        if {$user ne {} && [dict get $user active]} {
            set names [profile_names $store $uid]
            set displayName [profile_display_name $names $fallback]
            set username [dict get $user username]
        }
    }
    dict create display_name $displayName username $username
}

# Prefer an explicit public name, then a first name, without exposing surnames.
proc ::ttrek::web::user::profile_display_name {names fallback} {
    foreach key {display_name first_name} {
        if {[dict get $names $key] ne {}} {return [dict get $names $key]}
    }
    return $fallback
}

# Normalize an optional public handle; email remains the sign-in identifier.
proc ::ttrek::web::user::username_field {store fields} {
    if {![property $store collect_username]} {return {}}
    if {![dict exists $fields username]} {fail_message 400 username_required}
    set value [string tolower [string trim [dict get $fields username]]]
    if {![regexp {^[a-z][a-z0-9_]{2,31}$} $value]} {
        fail_message 400 username_constraints
    }
    return $value
}

# Test a normalized handle before writing; the unique constraint still wins races.
proc ::ttrek::web::user::check_username {store username {uid {}}} {
    if {$username eq {}} {return}
    set owner [one $store web_user_users [dict create username $username]]
    if {$owner ne {} && [dict get $owner id] ne $uid} {
        fail_message 409 username_conflict {} USERNAME
    }
}
