# Config-only callers can validate an address without opening the account store.
proc ::ttrek::web::user::bundled_copy {page} {
    package require ttrek-web-i18n 0.1.6
    ::ttrek::web::i18n::bundled_copy ttrek-web-user $page en
}

proc ::ttrek::web::user::page_copy {context {page user_account}} {
    set prose {}
    if {$page eq "user_account"} {
        set prose {admin_overview authenticator_help authenticator_password_help captcha_characters_instructions
            captcha_digits_instructions close_account_warning email_code_help email_login_help
            email_unverified_hint first_name_help google_already_linked google_link_email_help
            google_link_password_help last_name_privacy optional_display_name_help password_length_hint
            public_name_help recent_identity_required scan_authenticator stay_signed_in_help
            username_help username_retry_help}
    }
    ::ttrek::web::i18n::package_fields ttrek-web-user $page $context $prose
}

# Carry stable keys and substitutions through transaction rollback. Service
# callers get an English diagnostic; the HTTP boundary selects the language.
proc ::ttrek::web::user::fail_message {status key {tokens {}} {detail {}}} {
    set code [list WEB USER $status]
    if {$detail ne {}} {lappend code $detail}
    set diagnostic [lindex [dict get [bundled_copy user_messages] $key] 1]
    return -code error -errorcode $code -account-message [list $key $tokens] [string map $tokens $diagnostic]
}

proc ::ttrek::web::user::message_copy {context key {tokens {}}} {
    if {$key eq {}} {return {}}
    set labels [::ttrek::web::i18n::labels ttrek-web-user user_messages $context]
    return [string map $tokens [lindex [dict get $labels $key] 1]]
}

proc ::ttrek::web::user::error_copy {context options} {
    # Core form decoding failures carry an HTTP status but no account key.
    message_copy $context {*}[dict getdef $options -account-message invalid_form]
}
