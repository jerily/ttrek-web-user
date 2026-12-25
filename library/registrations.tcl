#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Use the normalized address without changing the identity of existing accounts.
proc ::ttrek::web::user::registration_plus_alias {store address} {
    expr {[property $store registration_block_plus_addresses] && [string first + $address] >= 0}
}

proc ::ttrek::web::user::check_registration_email {store address} {
    if {[registration_plus_alias $store $address]} {fail_message 400 registration_plus_alias}
}

# Look up a live registration without treating it as an account.
proc ::ttrek::web::user::registration {store id} {
    set row [one $store web_user_registrations [dict create id $id]]
    if {$row eq {} || [dict get $row expires] <= [clock seconds]} {return {}}
    return $row
}

# Resolve a verification request to its shared per-email attempt bucket.
proc ::ttrek::web::user::verification_email_key {store row} {
    set kind [dict get $row kind]
    if {$kind eq "google-verify"} {return [dict get $row uid]}
    if {$kind eq "verify"} {
        set subject [registration $store [dict get $row uid]]
    } elseif {$kind in {verify-email auth}} {
        set subject [user_by_id $store [dict get $row uid]]
    } else {return {}}
    expr {$subject eq {} ? {} : [dict get $subject email_key]}
}

# Insert one permanent account, translating a competing email claim into a conflict.
proc ::ttrek::web::user::insert_account {store values} {
    # A pending registration or email code may predate the current policy.
    if {[property $store registration_block_plus_addresses]} {
        check_registration_email $store [unseal $store [dict get $values email] [list email [dict get $values id]]]
    }
    check_username $store [dict get $values username]
    if {[catch {
        set db [dict get $store -connection]
        db_transaction $db {
            insert $store web_user_users $values
            set created [dict getdef $store -account-created {}]
            if {$created ne {}} {
                {*}$created $db [dict get $values id]
            }
        }
    } message opts]} {
        if {[one $store web_user_users [dict create email_key [dict get $values email_key]]] ne {}} {
            fail_message 409 registration_completed
        }
        check_username $store [dict get $values username]
        return -options $opts $message
    }
}

# Copy the selected registration's credentials into a newly activated account.
proc ::ttrek::web::user::activate_registration {store pending} {
    set uid [dict get $pending id]
    set values [dict create id $uid active 1 verified 1 mfa_secret {} last_step -1 revision 0]
    foreach key {email_key email password username created_at} {dict set values $key [dict get $pending $key]}
    insert_account $store $values
    if {[dict get $pending first_name] ne {} || [dict get $pending display_name] ne {}} {
        insert $store web_user_profiles [dict create id $uid first_name [dict get $pending first_name] last_name [dict get $pending last_name] display_name [dict get $pending display_name]]
    }
    # The permanent email constraint serializes competing confirmations. A new
    # pending insert racing this cleanup cannot later replace the winning user.
    foreach other [rows $store web_user_registrations [dict create email_key [dict get $pending email_key]]] {
        set id [dict get $other id]
        remove $store web_user_registrations [dict create id $id]
        revoke $store $id
    }
    return $uid
}

# Save an independent registration pending email confirmation.
proc ::ttrek::web::user::action_register {config row fields} {
    set store [dict get $config -store]
    set names [name_fields $store $fields]
    set username [username_field $store $fields]
    check_username $store $username
    set address [email [dict get $fields email]]
    check_registration_email $store $address
    set hash [password_hash [dict get $fields password] [dict get $store -config]]
    set emailKey [email_key $store $address]
    set send [expr {[property $store verification_emails_enabled] &&
        ([dict get $config -config email_enabled] || [property $store show_verification_codes])}]
    set result [dict create view verify message registration_requested debug_code {} delivery {}]
    set uid {}
    set code [verification_code]
    if {[one $store web_user_users [dict create email_key $emailKey]] eq {}} {
        set uid user_[::ksuid::generate_ksuid]
        set pending [dict create id $uid email_key $emailKey email [seal $store $address [list email $uid]] \
            password [seal $store $hash [list password-hash $uid]] username $username first_name {} last_name {} display_name {} created_at [clock seconds] \
            expires [expr {[clock seconds] + [property $store code_ttl]}]]
        dict for {key value} $names {
            dict set pending $key [expr {$value eq {} ? {} : [seal $store $value [list profile $uid $key]]}]
        }
        insert $store web_user_registrations $pending
        if {$send} {dict set result delivery [list verify $address $code]}
        dict set result debug_code $code
    }
    dict set result token [rotate $store $row verify $uid $code]
    return $result
}

proc ::ttrek::web::user::verification_signs_in {config} {
    dict get $config -config login_after_email_verification
}

# Confirm exactly one registration, or mark an existing active account's email verified.
proc ::ttrek::web::user::action_verify {config row fields} {
    set store [dict get $config -store]
    set uid [dict get $row uid]
    set kind [dict get $row kind]
    if {$kind ni {verify verify-email google-verify}} {fail_message 400 invalid_or_expired_code}
    if {![challenge_allowed $config $row]} {fail_message 403 flow_unavailable}
    check_code $store $row $kind [dict get $fields code]
    if {$kind eq "google-verify"} {
        return [google_complete $config $row [pending_google_identity $store $row] login {} 1]
    }
    if {$kind eq "verify"} {
        set pending [registration $store $uid]
        if {$pending eq {}} {fail_message 400 invalid_or_expired_code}
        if {[property $store collect_username] && [dict exists $fields username]} {
            dict set pending username [username_field $store $fields]
        }
        activate_registration $store $pending
        # Activation revoked every pending session for this registration.
        set row {}
    }
    if {[verification_signs_in $config]} {
        return [sign_in_with_verified_email $store $row [user_by_id $store $uid] password-login]
    }
    if {$kind eq "verify-email"} {
        set user [user_by_id $store $uid]
        if {$user eq {} || ![dict get $user active]} {fail_message 400 invalid_or_expired_code}
        save_user $store $user {verified 1}
    }
    dict create token [rotate $store $row anon] view login message email_verified debug_code {} delivery {}
}

# Replace only this browser's verification code, preserving its chosen credentials.
proc ::ttrek::web::user::action_resend_verification {config row fields} {
    set store [dict get $config -store]
    if {![property $store verification_emails_enabled]} {fail_message 403 verification_emails_are_disabled}
    set uid [dict get $row uid]
    set kind [dict get $row kind]
    if {!([challenge_allowed $config $row] || ($kind eq "auth" && [flow_enabled $config password-login]))} {fail_message 403 flow_unavailable}
    if {$kind eq "google-verify"} {
        return [google_email_challenge $config $row [pending_google_identity $store $row]]
    }
    if {$kind eq "verify"} {
        set subject [registration $store $uid]
        if {$subject ne {}} {
            update $store web_user_registrations [dict create id $uid] \
                [dict create expires [expr {[clock seconds] + [property $store code_ttl]}]]
        }
    } elseif {$kind in {verify-email auth}} {
        set subject [user_by_id $store $uid]
        if {$subject ne {} && (![dict get $subject active] || [dict get $subject verified])} {set subject {}}
        set kind verify-email
    } else {set subject {}}
    if {$subject eq {}} {fail_message 400 restart_verification}
    set address [unseal $store [dict get $subject email] [list email $uid]]
    if {$kind eq "verify"} {check_registration_email $store $address}
    set code [verification_code]
    dict create token [rotate $store $row $kind $uid $code] view verify \
        message verification_requested debug_code $code delivery [list verify $address $code]
}
