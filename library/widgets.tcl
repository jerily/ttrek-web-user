#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Widget callback: properties request context -> trusted, escaped HTML fragment.
# Bind the mount and widget name in the host; consumers do not load our templates.
proc ::ttrek::web::user::widget {config name properties request context} {
    if {$name ne "profile"} {error "unknown ttrek-web-user widget: $name"}
    set properties [::ttrek::web::core::options {user_id {}} {*}$properties]
    set profile [public_profile [dict get $config -store] [dict get $properties user_id]]
    render_template $config profile.html.jinja \
        [::tjson::typed_to_json [list M [text_fields $profile]]]
}

proc ::ttrek::web::user::profile_card {config properties request context} {
    text_fields [public_profile [dict get $config -store] [dict get $properties user_id]]
}

# The account page and embedded controls use the same session, grants and flags.
proc ::ttrek::web::user::account_action_fields {config user public grants csrf returnQuery} {
    set store [dict get $config -store]
    set fields [text_fields [dict create prefix [dict get $config -prefix] csrf $csrf return_query $returnQuery \
        email [dict getdef $public email {}] display_name [dict getdef $public display_name {}] username [dict getdef $public username {}]]]
    dict set fields email_verified [list BOOL [dict getdef $public email_verified 0]]
    dict set fields mfa_enabled [list BOOL [dict getdef $public mfa_enabled 0]]
    dict set fields collect_profile [list BOOL [expr {[property $store collect_names] || [property $store collect_display_name] || [property $store collect_username]}]]
    dict set fields verification_emails_enabled [list BOOL [property $store verification_emails_enabled]]
    dict set fields can_manage_users [list BOOL [expr {"users.manage" in $grants}]]
    dict set fields google_enabled [list BOOL [dict get $config -config google_enabled]]
    dict set fields password_enabled [list BOOL [expr {$user eq {} || [has_password $user]}]]
    dict set fields google_linked [list BOOL [expr {$user ne {} && [google_linked $store [dict get $user id]]}]]
    return $fields
}

proc ::ttrek::web::user::account_actions {config properties request context} {
    set store [dict get $config -store]
    set token [cookie_token $config $request]
    set user [require_user $store [session $store $token]]
    account_action_fields $config $user [public_user $store $user] [permissions $store [dict get $user id]] \
        [csrf_token $config $token] {}
}

# Access resolver for a widget registry using this account mount.
proc ::ttrek::web::user::widget_access {config rule request context} {
    if {[dict exists $rule permission]} {
        return [authorize_permission $config [dict get $rule permission] $request $context widget {}]
    }
    authorize $config $request $context widget {}
}
