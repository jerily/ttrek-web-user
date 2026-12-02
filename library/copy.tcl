# Config-only callers can validate an address without opening the account store.
proc ::ttrek::web::user::bundled_copy {page} {
    package require ttrek-web-i18n 0.1.3
    ::ttrek::web::i18n::bundled_copy ttrek-web-user $page en
}

proc ::ttrek::web::user::page_copy {context {page user_account}} {
    set mount [dict getdef $context i18n_mount {-locales en}]
    set properties [dict create package ttrek-web-user source_locale en page $page \
        locale [dict getdef $context i18n_locale {}]]
    ::ttrek::web::i18n::maker $mount $properties {} $context fields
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
    set fields [page_copy $context user_messages]
    set labels [lindex [dict get $fields copy] 1]
    return [string map $tokens [lindex [dict get $labels $key] 1]]
}

proc ::ttrek::web::user::error_copy {context options} {
    # Core form decoding failures carry an HTTP status but no account key.
    message_copy $context {*}[dict getdef $options -account-message invalid_form]
}
