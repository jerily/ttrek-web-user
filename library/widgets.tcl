#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Widget callback: properties request context -> trusted, escaped HTML fragment.
# Bind the mount and widget name in the host; consumers do not load our templates.
proc ::ttrek::web::user::widget {config name properties request context} {
    if {$name ne "profile"} {error "unknown ttrek-web-user widget: $name"}
    set properties [::ttrek::web::core::options {user_id {}} {*}$properties]
    set fields [profile_card $config $properties $request $context]
    render_template $config profile.html.jinja \
        [::tjson::typed_to_json [list M [::ttrek::web::core::browser_fields $fields]]]
}

proc ::ttrek::web::user::profile_card {config properties request context} {
    set member [lindex [dict get [::ttrek::web::i18n::labels ttrek-web-user user_account $context] member] 1]
    text_fields [public_profile [dict get $config -store] [dict get $properties user_id] $member]
}

# The account page and embedded controls use the same session, grants and flags.
proc ::ttrek::web::user::account_action_fields {config user public csrf returnQuery} {
    set store [dict get $config -store]
    set fields [text_fields [dict create assets [dict get $config -config assets_url] prefix [dict get $config -prefix] csrf $csrf return_query $returnQuery \
        email [dict getdef $public email {}] display_name [dict getdef $public display_name {}] username [dict getdef $public username {}]]]
    if {$user ne {}} {
        set names [profile_names $store [dict get $user id]]
        dict set fields display_name [list S [profile_display_name $names {}]]
    }
    dict set fields email_verified [list BOOL [dict getdef $public email_verified 0]]
    dict set fields mfa_enabled [list BOOL [dict getdef $public mfa_enabled 0]]
    dict set fields collect_profile [list BOOL [expr {[property $store collect_names] || [property $store collect_display_name] || [property $store collect_username]}]]
    dict set fields verification_emails_enabled [list BOOL [property $store verification_emails_enabled]]
    dict set fields google_available [list BOOL [flow_enabled $config google]]
    dict set fields email_login_available [list BOOL [flow_enabled $config email-login]]
    dict set fields password_login_available [list BOOL [flow_enabled $config password-login]]
    dict set fields password_enabled [list BOOL [expr {[flow_enabled $config password-login] && ($user eq {} || [has_password $user])}]]
    dict set fields separate_registration [list BOOL [expr {[dict get $config -default-flow] eq "password-login"}]]
    dict set fields google_linked [list BOOL [expr {[flow_enabled $config google] && $user ne {} && [google_linked $store [dict get $user id]]}]]
    return $fields
}

proc ::ttrek::web::user::account_actions {config properties request context} {
    set store [dict get $config -store]
    set token [cookie_token $config $request]
    set user [require_user $store [session $store $token]]
    set fields [account_action_fields $config $user [public_user $store $user] \
        [csrf_token $config $token] {}]
    dict set fields action_links [account_links $config user/account_actions.links $request $context]
    dict merge $fields [page_copy $context]
}

proc ::ttrek::web::user::account_link_access {signedIn grants rule request context} {
    expr {$signedIn && (![dict exists $rule permission] || [permission_granted $grants [dict get $rule permission]])}
}

proc ::ttrek::web::user::account_links {config point request context} {
    ::ttrek::web::core::placement_links $point $request $context [list ::ttrek::web::user::widget_access $config]
}

# Access resolver for a widget registry using this account mount.
proc ::ttrek::web::user::widget_access {config rule request context} {
    if {[dict exists $rule permission]} {
        return [authorize_permission $config [dict get $rule permission] $request $context widget {}]
    }
    authorize $config $request $context widget {}
}

proc ::ttrek::web::user::masked_email {email} {
    return "[string index $email 0]•••@[lindex [split $email @] end]"
}

# Choose the signed-in label using the profile fields enabled on this mount.
proc ::ttrek::web::user::menu_identity {store user identity} {
    if {$identity ni {auto first_name display_name username email}} {error "Unknown account menu identity"}
    foreach {key policy} {first_name collect_names display_name collect_display_name username collect_username} {
        if {$identity ni [list auto $key] || ![property $store $policy]} continue
        set label [dict getdef $user $key {}]
        if {$key eq "display_name"} {
            # public_user supplies a fallback; only use a configured display name here.
            set label [dict get [profile_names $store [dict get $user id]] display_name]
        }
        if {$label eq {}} continue
        set words [regexp -all -inline {\S+} $label]
        if {$key eq "first_name" && [dict getdef $user last_name {}] ne {}} {lappend words [dict get $user last_name]}
        set initials [string index [lindex $words 0] 0]
        if {[llength $words] > 1} {append initials [string index [lindex $words end] 0]}
        return [list $label [string toupper $initials]]
    }
    set email [dict get $user email]
    return [list [masked_email $email] [string toupper [string index $email 0]]]
}

proc ::ttrek::web::user::menu_fields {config properties request context} {
    set user [current_user $config $request $context]
    set fields [text_fields [dict create prefix [dict get $config -prefix] assets [dict get $config -config assets_url] \
        account_home [dict get $config -account-home]]]
    dict set fields separate_registration [list BOOL [expr {[dict get $config -default-flow] eq "password-login"}]]
    dict set fields menu_links [account_links $config user/menu.links $request $context]
    dict set fields signed_in [list BOOL [expr {$user ne {}}]]
    if {$user ne {}} {
        lassign [menu_identity [dict get $config -store] $user [dict getdef $properties identity auto]] label initials
        dict set fields label [list S $label]
        dict set fields initials [list S $initials]
        dict set fields csrf [list S [csrf_token $config [cookie_token $config $request]]]
    } else {
        set target [expr {[dict exists $request path] ? [request_target $request] : {}}]
        dict set fields return_query [list S [return_query $target]]
    }
    return [dict merge $fields [page_copy $context]]
}

# Native layouts can request the same fragment as a registered widget.
proc ::ttrek::web::user::menu_fragment {config request context params} {
    set target [requested_return_to $request]
    set fields [menu_fields $config {} [dict replace $request path $target queryString {}] $context]
    set json [::tjson::typed_to_json [list M [::ttrek::web::core::browser_fields $fields]]]
    ::ttrek::web::core::response 200 [render_template $config menu.html.jinja $json]
}

proc ::ttrek::web::user::account_asset {name mime request context params} {
    variable root
    set result [::ttrek::web::core::response 200 [::ttrek::web::core::read_text [file join $root assets $name]] "$mime; charset=utf-8"]
    dict set result headers cache-control {public, max-age=3600}
    return $result
}
