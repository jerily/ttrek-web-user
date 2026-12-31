#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Each action runs inside the shared request transaction. Delivery follows commit.
proc ::ttrek::web::user::action_login {config row fields} {
    set store [dict get $config -store]
    set result [dict create message {} debug_code {} delivery {}]
    set address [email [dict get $fields email]]
    set user [user_by_email $store $address]
    if {$user eq {}} {
        # Match a normal password verification's work for an unknown address.
        package require bcrypt
        ::bcrypt::hashpw [random_token] [::bcrypt::gensalt [property $store bcrypt_cost]]
        fail_message 401 invalid_email_or_password
    }
    if {![password_ok $store $user [dict get $fields password]] || ![dict get $user active]} {fail_message 401 invalid_email_or_password}
    set kind [expr {[dict get $user mfa_secret] eq {} ? "auth" : "two-factor"}]
    set changes {}
    if {$kind eq "auth"} {set changes [dict create last_login_at [clock seconds] last_seen_at [clock seconds]]}
    save_user $store $user $changes
    set staySignedIn [expr {[dict exists $fields stay_signed_in] && [dict get $fields stay_signed_in] eq "1"}]
    dict set result token [rotate $store $row $kind [dict get $user id] {} $staySignedIn password-login]
    dict set result view [expr {$kind eq "auth" ? "account" : "two-factor"}]
    return $result
}

# Issue a session-bound reset challenge for an active account.
proc ::ttrek::web::user::action_forgot {config row fields} {
    set store [dict get $config -store]
    set result [dict create message {} debug_code {} delivery {}]
    set address [email [dict get $fields email]]
    set user [user_by_email $store $address]
    set code [verification_code]
    set uid {}
    if {$user ne {} && [dict get $user active] && [has_password $user]} {
        set uid [dict get $user id]
        dict set result delivery [list reset $address $code]
        dict set result debug_code $code
    }
    dict set result token [rotate $store $row reset $uid $code]
    dict set result view reset
    dict set result message reset_requested
    return $result
}

# Change the password once, verify email ownership and revoke old sessions.
proc ::ttrek::web::user::action_reset {config row fields} {
    set store [dict get $config -store]
    set uid [dict get $row uid]
    set result [dict create message {} debug_code {} delivery {}]
    check_code $store $row reset [dict get $fields code]
    set user [user_by_id $store $uid]
    if {$user eq {} || ![has_password $user]} {fail_message 400 invalid_or_expired_code}
    set hash [password_hash [dict get $fields password] [dict get $store -config]]
    save_user $store $user [dict create password [seal $store $hash [list password-hash $uid]] verified 1]
    # Reset does not remove MFA and never signs the browser in automatically.
    revoke $store $uid
    dict set result token [new_session $store]
    dict set result view login
    dict set result message password_changed_sign_in_again
    dict set result delivery [notification $store $user password-changed]
    return $result
}

# Verify current credentials and replace the password atomically.
proc ::ttrek::web::user::action_change_password {config row fields} {
    set store [dict get $config -store]
    set user [require_user $store $row]
    confirm_credentials $config $row $user [field_or_empty $fields current_password]
    if {[dict get $fields password] ne [dict get $fields confirm_password]} {fail_message 400 new_passwords_do_not_match}
    set hash [password_hash [dict get $fields password] [dict get $store -config]]
    set uid [dict get $user id]
    save_user $store $user [dict create password [seal $store $hash [list password-hash $uid]]]
    revoke $store $uid
    # Keep this authenticated browser signed in with a fresh token. MFA settings
    # and replay state remain unchanged; all old sessions/challenges are revoked.
    return [dict create token [new_session $store auth $uid {} [session_persistent $row]] view account \
        message password_changed debug_code {} \
        delivery [notification $store $user password-changed]]
}

# Permanently remove this account after rechecking its current password.
proc ::ttrek::web::user::action_close_account {config row fields} {
    set store [dict get $config -store]
    set user [require_user $store $row]
    confirm_credentials $config $row $user [field_or_empty $fields current_password]
    # Serialize closure with password/profile/MFA changes before removing data.
    set user [save_user $store $user {}]
    set uid [dict get $user id]
    foreach pending [rows $store web_user_registrations [dict create email_key [dict get $user email_key]]] {
        set id [dict get $pending id]
        revoke $store $id
        remove $store web_user_registrations [dict create id $id]
    }
    revoke $store $uid
    remove $store web_user_profiles [dict create id $uid]
    remove $store web_user_identities [dict create uid $uid]
    if {[remove $store web_user_users [dict create id $uid revision [dict get $user revision]]] != 1} {
        fail_message 409 account_changed_retry_the_request
    }
    return [dict create token [new_session $store] view login \
        message your_account_has_been_closed debug_code {} delivery {}]
}

# Complete the pending authenticator challenge without permitting replay.
proc ::ttrek::web::user::action_two_factor {config row fields} {
    set store [dict get $config -store]
    set uid [dict get $row uid]
    set result [dict create message {} debug_code {} delivery {}]
    if {[dict get $row kind] ne "two-factor" || ![challenge_allowed $config $row]} {fail_message 401 sign_in_first}
    set user [user_by_id $store $uid]
    if {$user eq {} || ![dict get $user active] || [dict get $user mfa_secret] eq {}} {fail_message 401 sign_in_again}
    set secret [unseal $store [dict get $user mfa_secret] [list mfa $uid]]
    set step [totp_step $store $secret [dict get $fields code] [dict get $user last_step]]
    if {$step < 0} {
        fail_message 401 authenticator_code_used {} TOTP
    }
    set now [clock seconds]
    set changes [dict create last_step $step last_login_at $now last_seen_at $now]
    if {[dict exists $row email_login_pending] && [dict get $row email_login_pending]} {
        dict set changes last_email_login_at $now
    }
    save_user $store $user $changes
    dict set result token [rotate $store $row auth $uid {} [session_persistent $row] [dict getdef $row auth_flow {}]]
    if {[dict exists $row google_verified_at]} {google_mark_session $store [dict get $result token] [dict get $row google_verified_at]}
    if {[dict exists $row email_verified_at]} {email_mark_session $store [dict get $result token] [dict get $row email_verified_at]}
    dict set result view account
    return $result
}

# Enroll an authenticator only after verified email and password checks.
proc ::ttrek::web::user::action_two_factor_setup {config row fields} {
    set store [dict get $config -store]
    set uid [dict get $row uid]
    set result [dict create message {} debug_code {} delivery {}]
    set user [require_user $store $row]
    if {![dict get $user verified]} {fail_message 403 mfa_requires_verified_email}
    if {[dict get $user mfa_secret] ne {}} {fail_message 409 mfa_already_enabled}
    if {[dict get $fields operation] eq "begin"} {
        set proof [confirm_credentials $config $row $user [field_or_empty $fields password]]
        package require tmfa
        # RFC 6238 recommends a key the size of the selected HMAC output.
        set bytes [dict get {SHA1 20 SHA256 32 SHA512 64} [property $store totp_algorithm]]
        set secret [string trimright [::tmfa::base32_encode [::twebserver::random_bytes $bytes]] =]
        if {[::tsession::sql::update [dict get $store -sessions] [dict get $row id] \
            [dict create pending_secret_flow $proof pending_secret [seal $store $secret [list mfa $uid]] expires [expr {[clock seconds] + [property $store challenge_ttl]}]]] != 1} {
            fail_message 409 session_changed_retry_the_request
        }
        dict set result token {}
        dict set result view two-factor/setup
    } elseif {[dict get $fields operation] eq "confirm"} {
        if {[dict get $row pending_secret] eq {} || ![setup_proof_allowed $config $row $user]} {fail_message 400 start_authenticator_setup_first}
        set secret [unseal $store [dict get $row pending_secret] [list mfa $uid]]
        set step [totp_step $store $secret [dict get $fields code] -1]
        if {$step < 0} {fail_message 401 invalid_authenticator_code}
        save_user $store $user [dict create mfa_secret [dict get $row pending_secret] last_step $step]
        revoke $store $uid
        dict set result token [new_session $store auth $uid {} [session_persistent $row]]
        dict set result view account
        dict set result message mfa_enabled
        dict set result delivery [notification $store $user mfa-enabled]
    } else {fail_message 400 unknown_setup_operation}
    return $result
}

# Remove an authenticator after checking both password and OTP.
proc ::ttrek::web::user::action_two_factor_disable {config row fields} {
    set store [dict get $config -store]
    set uid [dict get $row uid]
    set result [dict create message {} debug_code {} delivery {}]
    set user [require_user $store $row]
    confirm_credentials $config $row $user [field_or_empty $fields password]
    if {[dict get $user mfa_secret] eq {}} {fail_message 401 invalid_credentials}
    set secret [unseal $store [dict get $user mfa_secret] [list mfa $uid]]
    if {[totp_step $store $secret [dict get $fields code] [dict get $user last_step]] < 0} {fail_message 401 authenticator_code_rejected}
    save_user $store $user {mfa_secret {} last_step -1}
    revoke $store $uid
    dict set result token [new_session $store auth $uid {} [session_persistent $row]]
    dict set result view account
    dict set result message mfa_disabled
    dict set result delivery [notification $store $user mfa-disabled]
    return $result
}

# Replace the authenticated session with an anonymous session.
proc ::ttrek::web::user::action_logout {config row fields} {
    set store [dict get $config -store]
    set result [dict create message {} debug_code {} delivery {}]
    dict set result token [rotate $store $row anon]
    dict set result view login
    dict set result message you_have_signed_out
    return $result
}

# Require an authenticated active account.
proc ::ttrek::web::user::require_user {store row} {
    set user [authenticated $store $row]
    if {$user eq {}} {fail_message 401 sign_in_first}
    return $user
}
# Validate the challenge purpose and its stored code verifier.
proc ::ttrek::web::user::check_code {store row kind code} {
    if {[dict get $row kind] ne $kind || [dict get $row uid] eq {} ||
        ![verify_tag $store [dict get $row code_tag] $code [list code [dict get $row id]]]} {
        fail_message 400 invalid_or_expired_code
    }
}

# Update configured profile fields while preserving unique public handles.
proc ::ttrek::web::user::action_profile {config row fields} {
    set store [dict get $config -store]
    set user [require_user $store $row]
    set names [name_fields $store $fields [property $store require_profile_name]]
    set changes {}
    if {[property $store collect_username]} {
        set username [username_field $store $fields]
        check_username $store $username [dict get $user id]
        dict set changes username $username
    }
    # A savepoint lets PostgreSQL inspect the winning username after a race.
    if {[catch {
        db_transaction [dict get $store -connection] {save_user $store $user $changes}
    } message opts]} {
        if {[dict exists $changes username]} {check_username $store $username [dict get $user id]}
        return -options $opts $message
    }
    save_profile $store [dict get $user id] $names
    dict create token {} view account message profile_updated debug_code {} delivery {}
}
