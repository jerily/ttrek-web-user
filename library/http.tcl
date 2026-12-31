#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Read and verify the account cookie.
proc ::ttrek::web::user::cookie_token {config request} {
    ::tsession::cookie::read [dict get $config -session-cookie] $request
}
# Set persistence only after authentication, bounded by the stored expiry.
proc ::ttrek::web::user::set_cookie {config response token} {
    set issued [::tsession::cookie::issue [dict get $config -session-cookie] {} $token]
    set cookie [dict get $issued headers Set-Cookie]
    set row [session [dict get $config -store] $token]
    if {$row ne {} && [dict get $row kind] eq "auth" && [session_persistent $row]} {
        append cookie "; Max-Age=[expr {max(0, [dict get $row expires] - [clock seconds])}]"
    }
    ::twebserver::add_header $response Set-Cookie $cookie
}
# Derive the session-bound CSRF token.
proc ::ttrek::web::user::csrf_token {config token} {tag [dict get $config -store] $token csrf}
# Public callbacks for hosts and mounted content packages.
proc ::ttrek::web::user::current_user {config request {context {}}} {
    set store [dict get $config -store]
    set token [cookie_token $config $request]
    set row [session $store $token]
    if {$row eq {} || [dict get $row kind] ne "auth"} {return {}}
    set key [list current_user $store $token]
    if {[request_get $key user]} {return $user}
    # Accounts own both these tables. Sessions are resolved through tsession's
    # API above; do not join against another package's storage schema.
    set query [db_join [db_select [db_table web_user_users -as u] \
        -expr {u.*, p.first_name AS profile_first_name, p.last_name AS profile_last_name, p.display_name AS profile_display_name}] \
        [db_table web_user_profiles -as p] -expr {u.tenant = p.tenant AND u.id = p.id} -type left]
    set query [db_where $query [db_and \
        [db_eq [db_col tenant -table u] [db_value [dict get $store -tenant] -type text]] \
        [db_eq [db_col id -table u] [db_value [dict get $row uid] -type text]] \
        [db_eq [db_col active -table u] [db_value 1 -type integer]]]]
    set user [lindex [dict get [db_execute [dict get $store -connection] $query] rows] 0]
    if {$user eq {}} {return [request_put $key {}]}
    set profile {}
    foreach field {first_name last_name display_name} {
        dict set profile $field [expr {[dict exists $user profile_$field] ? [dict get $user profile_$field] : {}}]
        dict unset user profile_$field
    }
    if {![dict exists $user username]} {dict set user username {}}
    request_put [list authenticated $store [dict get $row uid]] $user
    record_visit $store $user
    request_put $key [public_user $store $user $profile]
}
# Allow a host action only for an authenticated account.
proc ::ttrek::web::user::authorize {config request context action path} {expr {[current_user $config $request $context] ne {}}}
# Bind a named permission to the generic wiki/blog authorization callback.
# Read grants on every call so revocation also applies to open editor forms.
proc ::ttrek::web::user::authorize_permission {config permission request context action path} {
    set user [current_user $config $request $context]
    expr {$user ne {} && [has_permission [dict get $config -store] [dict get $user id] $permission]}
}
# Issue or validate a session-bound CSRF token and origin.
proc ::ttrek::web::user::csrf {config action request context submitted} {
    set token [cookie_token $config $request]
    if {[session [dict get $config -store] $token] eq {}} {return [expr {$action eq "issue" ? "" : 0}]}
    if {$action eq "issue"} {return [csrf_token $config $token]}
    expr {[verify_tag [dict get $config -store] $submitted $token csrf] && [same_origin $config $request]}
}
proc ::ttrek::web::user::same_origin {config request} {
    set expectedOrigin [dict get $config -config origin]
    set host [::ttrek::web::core::header $request host]
    # LOCAL browsers may use either loopback name and a custom listening port.
    # Still require the submitted Origin to match that request's host and port.
    if {[property [dict get $config -store] allow_loopback_origin] &&
        [regexp -nocase {^(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?$} $host]} {
        set expectedOrigin [lindex [split $expectedOrigin :] 0]://[string tolower $host]
    }
    expr {[::ttrek::web::core::header $request origin] eq {} || [::ttrek::web::core::header $request origin] eq $expectedOrigin}
}
# Encode ordinary fields as explicit JSON strings.
proc ::ttrek::web::user::text_fields {values} {
    set result {}
    dict for {key value} $values {dict set result $key [list S $value]}
    return $result
}
# Render the selected form with escaped account data.
proc ::ttrek::web::user::render {config view token {extra {}} {requestContext {}}} {
    set store [dict get $config -store]
    set row [session $store $token]
    set user [authenticated $store $row]
    set copy [page_copy $requestContext]
    set labels [::ttrek::web::i18n::labels ttrek-web-user user_account $requestContext]
    set title [lindex [dict get $labels title_[string map {- _ / _} $view]] 1]
    set fields [dict merge [dict create title $title \
        canonical_path [dict getdef $requestContext canonical_path {}] \
        view $view prefix [dict get $config -prefix] brand [dict get $config -config title] \
        csrf [csrf_token $config $token] message {} debug_code {} email {} first_name {} last_name {} display_name {} username {} qr {} secret {} captcha_png {} captcha_id {} return_query {}] $extra]
    set usernameConflict 0
    if {[dict exists $extra username_conflict]} {set usernameConflict [dict get $extra username_conflict]}
    set public {}
    if {$user ne {}} {
        set public [public_user $store $user]
        foreach key {email first_name last_name display_name username} {dict set fields $key [dict get $public $key]}
        if {$view eq "profile"} {
            dict set fields display_name [dict get [profile_names $store [dict get $user id]] display_name]
            foreach key {first_name last_name display_name username} {
                if {[dict exists $extra $key]} {dict set fields $key [dict get $extra $key]}
            }
        }
    }
    if {$view in {account profile change-password close-account two-factor/setup two-factor/disable google/link}} {require_user $store $row}
    if {$view eq "two-factor/setup" && [dict get $row pending_secret] ne {} && [setup_proof_allowed $config $row $user]} {
        set secret [unseal $store [dict get $row pending_secret] [list mfa [dict get $user id]]]
        package require tmfa
        set uri [::tmfa::keyuri $secret totp [dict get $fields email] -issuer [dict get $config -config issuer] {*}[totp_options $store]]
        package require tqrcodegen
        dict set fields qr [::tqrcodegen::encode_to_svg $uri]
        dict set fields secret $secret
        dict set fields totp_algorithm [property $store totp_algorithm]
        dict set fields totp_period [property $store totp_period]
        if {[property $store show_verification_codes]} {dict set fields debug_code [totp_code $store $secret]}
    }
    if {$view eq "two-factor" && $row ne {} && [dict get $row kind] eq "two-factor" && [challenge_allowed $config $row] && [property $store show_verification_codes]} {
        set pending [user_by_id $store [dict get $row uid]]
        if {$pending ne {} && [dict get $pending mfa_secret] ne {}} {
            dict set fields debug_code [totp_code $store [unseal $store [dict get $pending mfa_secret] [list mfa [dict get $pending id]]]]
        }
    }
    if {$view eq "two-factor/disable" && [dict getdef $public mfa_enabled 0] && [property $store show_verification_codes]} {
        dict set fields debug_code [totp_code $store [unseal $store [dict get $user mfa_secret] [list mfa [dict get $user id]]]]
    }
    if {![property $store show_verification_codes]} {dict set fields debug_code {}}
    dict set fields password_min_length [property $store password_min_length]
    dict set fields captcha_length [property $store captcha_length]
    dict set fields totp_digits [property $store totp_digits]
    set grants [permissions $store [dict getdef $user id {}]]
    set actions [account_action_fields $config $user $public [dict get $fields csrf] [dict get $fields return_query]]
    dict set actions action_links [::ttrek::web::core::placement_links user/account_actions.links {} $requestContext \
        [list ::ttrek::web::user::account_link_access [expr {$user ne {}}] $grants]]
    set context [dict merge [dict get $config -config properties] $actions [text_fields $fields] $copy]
    if {[dict get $fields message] ne {}} {
        set html [::ttrek::web::i18n::render_markdown [dict getdef $requestContext i18n_mount {}] [dict get $fields message]]
        ::ttrek::web::core::place_widget context user:message $html
    }
    foreach key {collect_names collect_display_name collect_username} {
        dict set context $key [list BOOL [property $store $key]]
    }
    dict set context display_name_required [list BOOL [display_name_required $store $view]]
    dict set context captcha_letters [list BOOL [property $store captcha_letters]]
    set useFormDetails [honeypot_required $store $view]
    dict set context use_form_details [list BOOL $useFormDetails]
    if {$useFormDetails} {
        set nonce [binary encode base64 -maxlen 0 [::twebserver::random_bytes 18]]
        dict set context form_style_nonce [list S $nonce]
    }
    dict set context username_conflict [list BOOL $usernameConflict]
    dict set context reload_form [list BOOL [expr {[dict exists $extra reload_form] && [dict get $extra reload_form]}]]
    dict set context stay_signed_in [list BOOL [expr {[dict exists $extra stay_signed_in] && [dict get $extra stay_signed_in] eq "1"}]]
    dict set context signed_in [list BOOL [expr {$user ne {}}]]
    dict set context permissions [list L [lmap grant $grants {list S $grant}]]
    set target [dict getdef $requestContext return_to {}]
    dict set context confirm_profile [list BOOL [expr {$view eq "profile" && [property $store require_profile_name] && $target ne {}}]]
    set intent [dict getdef $requestContext entry_intent [expr {$view eq "register" ? "register" : "login"}]]
    dict set context email_entry_url [list S [flow_url [dict get $config -prefix] $intent email-login $target]]
    foreach entry {login register} {
        set url [dict get $config -prefix]/$entry[return_query $target]
        if {[dict get $config -default-flow] ne "password-login"} {
            set url [flow_url [dict get $config -prefix] $entry password-login $target]
        }
        dict set context password_${entry}_url [list S $url]
    }
    dict set context password_entry_url [dict get $context password_${intent}_url]
    set reloadUrl [dict get $config -prefix]/$view[return_query $target]
    if {$view in {login register} && [dict get $config -default-flow] ne "password-login"} {
        set reloadUrl [flow_url [dict get $config -prefix] $view password-login $target]
    }
    dict set context reload_url [list S $reloadUrl]
    dict set context proof_return_query [list S [return_query [dict get $config -prefix]/$view]]
    dict set context multiple_flows [list BOOL [expr {[llength [dict get $config -flows]] > 1}]]
    set context [::ttrek::web::core::layout_fields $context [dict getdef $config -layout-context {}]]

    set context [::ttrek::web::core::page_layout $context $requestContext]
    set result [::ttrek::web::core::response 200 [render_template $config form.html.jinja \
        [::tjson::typed_to_json [list M [::ttrek::web::core::browser_fields $context]]]]]
    if {$useFormDetails} {
        set policy [dict get $result headers content-security-policy]
        dict set result headers content-security-policy [string map [list "style-src 'self'" "style-src 'self' 'nonce-$nonce'"] $policy]
    }
    return $result
}
# Keep expected account errors inside a usable form, without replaying secrets.
proc ::ttrek::web::user::form_error {config view token context fields message status detail needsCaptcha} {
    set store [dict get $config -store]
    set row [session $store $token]
    set kind [expr {$row eq {} ? "" : [dict get $row kind]}]
    if {$view eq "logout"} {set view account}
    if {$view eq "resend-verification"} {set view [expr {$kind eq "auth" ? "account" : "verify"}]}
    if {$view in {account profile change-password close-account two-factor/setup two-factor/disable google/link} &&
        [authenticated $store $row] eq {}} {
        if {![dict exists $context return_to] || [dict get $context return_to] eq {}} {
            dict set context return_to [dict get $config -prefix]/[expr {$view eq "account" ? "" : $view}]
        }
        set view [entry_view login [dict get $config -default-flow]]
    }
    # Expired challenges must restart their flow instead of offering a dead form.
    if {$view eq "two-factor" && ($kind ne "two-factor" || ![challenge_allowed $config $row])} {set view [entry_view login [dict get $config -default-flow]]}
    if {$view eq "verify" && ($kind ni {verify google-verify verify-email} || ![challenge_allowed $config $row])} {set view [entry_view register [dict get $config -default-flow]]}
    if {$view eq "reset" && $kind ne "reset"} {set view forgot}
    if {$view eq "email-login/verify" && $kind ne "email-login"} {set view email-login}
    if {$row eq {}} {
        set token {}
        if {$status != 429} {
            try {
                throttle $store [list browse [peer $context]] [property $store browse_limit]
                set token [new_session $store]
            } trap {WEB USER} {message opts} {
                set message [error_copy $context $opts]
                set status [lindex [dict get $opts -errorcode] 2]
            }
        }
    }
    set extra [redisplay_fields $fields $message]
    if {$status == 409 && $detail eq "USERNAME" && $view eq "verify"} {
        dict set extra username_conflict 1
    }
    if {$status == 429 || $token eq {}} {
        dict set extra reload_form 1
        set needsCaptcha 0
    }
    try {
        return [form_response $config $view $token $context $extra $status $needsCaptcha]
    } trap {WEB CORE} {message opts} - trap {WEB USER} {message opts} {
        # A CAPTCHA issuance limit must also stay HTML, without another issuance.
        dict set extra message [error_copy $context $opts]
        dict set extra reload_form 1
        return [form_response $config $view $token $context $extra [lindex [dict get $opts -errorcode] 2] 0]
    }
}
# A verification-only flow supplies the confirmed UID. Sign-in flows notify
# through the authenticated session after all required factors are complete.
proc ::ttrek::web::user::notify_verified_identity {config request token {verifiedUid {}}} {
    set callback [dict get $config -config verified_identity_callback]
    if {$callback eq {}} {return}
    if {$verifiedUid eq {}} {
        set store [dict get $config -store]
        set user [authenticated $store [session $store $token]]
        if {$user eq {} || ![dict get $user verified]} {return}
        set verifiedUid [dict get $user id]
    }
    {*}$callback $request $verifiedUid
}
# Shared request guard; concrete endpoints supply their own action procedure.
proc ::ttrek::web::user::handle {config view handler challenge request context} {
    set config [::ttrek::web::core::bind_layout_context $config $request $context]
    # Login and registration can render the same view. Keep the route before flow selection.
    dict set context canonical_path [dict get $request path]
    set token {}
    set fields {}
    try {
        set store [dict get $config -store]
        set token [cookie_token $config $request]
        set row [session $store $token]
        record_visit $store [authenticated $store $row]
        set returnTo [requested_return_to $request]
        dict set context return_to $returnTo
        set destination [expr {$returnTo eq {} ? [dict get $config -config account_home] : $returnTo}]
        if {[dict get $request method] ne "POST"} {
            if {$view in {account profile change-password close-account two-factor/setup two-factor/disable google/link} &&
                [authenticated $store $row] eq {}} {
                return [sign_in_redirect $config $request]
            }
            if {$destination ne {} && $view in {login register email-login/verify} && [authenticated $store $row] ne {}} {
                return [redirect $destination]
            }
            if {$view in {login register}} {
                dict set context entry_intent $view
                set choices [query_values $request flow]
                set flow [dict get $config -default-flow]
                if {[llength $choices]} {
                    set flow [lindex $choices 0]
                    if {[llength $choices] != 1 || ![flow_enabled $config $flow]} {
                        return [::ttrek::web::core::response 404 [message_copy $context page_not_found] text/plain]
                    }
                }
                set view [entry_view $view $flow]
                if {$view eq "unavailable"} {return [form_response $config $view {} $context {} 503]}
            }
            if {$view eq "verify" && ![flow_enabled $config password-login] &&
                ([dict getdef $row kind {}] ne "google-verify" || ![flow_enabled $config google])} {
                return [::ttrek::web::core::response 404 [message_copy $context page_not_found] text/plain]
            }
            if {$view eq "two-factor" && [dict getdef $row kind {}] eq "two-factor" && ![challenge_allowed $config $row]} {
                return [redirect [dict get $config -prefix]/login[return_query $returnTo]]
            }
            if {$row eq {}} {
                # Avoid unbounded anonymous-session creation from one peer.
                throttle $store [list browse [peer $context]] [property $store browse_limit]
                set token [new_session $store]
            }
            if {$view eq "email-login/verify" && ($row eq {} || [dict get $row kind] ne "email-login")} {
                return [set_cookie $config [redirect [dict get $config -prefix]/email-login[return_query $returnTo]] $token]
            }
            return [form_response $config $view $token $context]
        }
        set fields [::ttrek::web::core::form $request [property $store form_max_bytes]]
        if {$row eq {} || ![dict exists $fields csrf] || ![csrf $config verify $request $context [dict get $fields csrf]]} {fail_message 403 reload_form_csrf}
        set operation [dict get $config -operations $view]
        set current [authenticated $store $row]
        if {$current ne {} && ![password_usable $config $current] && $view in {change-password close-account two-factor/setup two-factor/disable}} {
            set operation [passwordless_operation $operation $view]
        }
        if {[honeypot_required $store $view]} {
            foreach {name expected} {page_note {} page_layout standard} {
                if {![dict exists $fields $name] || [dict get $fields $name] ne $expected} {
                    fail_message 400 invalid_form
                }
                dict unset fields $name
            }
        }
        validate_form $request $fields $operation
        throttle $store [list post [peer $context]] [property $store post_limit]
        if {[dict exists $fields email]} {throttle $store [list $view [email [dict get $fields email]]] [property $store account_limit]}
        if {[dict get $row uid] ne {}} {throttle $store [list $view [dict get $row uid]] [property $store account_limit]}
        if {$view in {verify resend-verification}} {
            set emailKey [verification_email_key $store $row]
            if {$emailKey ne {}} {
                throttle $store [list verification $emailKey] [property $store challenge_limit]
                if {$view eq "resend-verification"} {
                    set cooldown $store
                    dict set cooldown -config throttle_window [property $store resend_cooldown]
                    throttle $cooldown [list resend $emailKey] 1
                }
            }
        }
        # Charge each OTP submission before the transaction so a failed check cannot roll it back.
        set setupConfirm [expr {$view eq "two-factor/setup" && [dict get $fields operation] eq "confirm"}]
        if {$challenge || $setupConfirm} {
            throttle $store [list challenge [dict get $row id]] [property $store challenge_limit]
        }
        if {$challenge || $setupConfirm || $view eq "two-factor/disable"} {
            # Keep the existing key for in-flight email challenges. Enrollment
            # can issue a new secret within the same authenticated session.
            set purpose email-login-attempts
            if {$setupConfirm} {
                set purpose [list setup-attempts [dict get $row pending_secret]]
            } elseif {$view eq "two-factor/disable"} {
                set purpose disable-attempts
            }
            set limit [tag $store [dict get $row id] $purpose]
            if {[increment_limit $store $limit [dict get $row expires]] > [property $store challenge_limit]} {
                fail_message 429 too_many_attempts_start_a_new_challenge
            }
        }
        if {[captcha_required $config $view $context] && ![check_form_captcha $config $view $row $fields]} {
            return [form_response $config $view $token $context \
                [redisplay_fields $fields [message_copy $context captcha_retry]] 400 1]
        }
        if {$view eq "email-login"} {
            set cooldown $store
            dict set cooldown -config throttle_window [property $store resend_cooldown]
            throttle $cooldown [list email-login-send [email_key $store [email [dict get $fields email]]]] [property $store email_login_send_limit]
        }
        db_transaction [dict get $store -connection] {
            set fresh [session $store $token]
            if {$fresh eq {}} {fail_message 401 session_expired_reload_the_form}
            if {$setupConfirm && [dict get $fresh pending_secret] ne [dict get $row pending_secret]} {
                fail_message 409 authenticator_setup_changed
            }
            set passwordCheck [expr {$view eq "login"}]
            set result [{*}$handler $config $fresh $fields]
            if {$view eq "profile"} {confirm_profile $store $fresh $returnTo}
            if {$view eq "verify" && [dict get $result view] eq "login"} {
                notify_verified_identity $config $request {} [dict get $fresh uid]
            } elseif {$view in {verify login email-login/verify two-factor}} {
                notify_verified_identity $config $request [dict get $result token]
            }
        }
        if {[dict get $result token] ne {}} {set token [dict get $result token]}
        deliver_after_commit $config [dict get $result delivery]
        if {$view eq "logout"} {
            return [set_cookie $config [redirect [dict get $config -prefix]/login 303] $token]
        }
        if {$view eq "profile" && $returnTo ne {}} {
            return [set_cookie $config [redirect $returnTo 303] $token]
        }
        if {$destination ne {} && $view in {login register verify two-factor email-login/verify} &&
            [authenticated $store [session $store $token]] ne {}} {
            return [set_cookie $config [redirect $destination] $token]
        }
        if {[dict get $config -config account_home] ne {} && [dict get $result view] eq "account" &&
            $view in {profile change-password two-factor/setup two-factor/disable}} {
            return [set_cookie $config [redirect [dict get $config -account-home]] $token]
        }
        set extra [dict create message [message_copy $context [dict get $result message]] debug_code [dict get $result debug_code]]
        set next [dict get $result view]
        if {$next eq "login"} {set next [entry_view login [dict get $config -default-flow]]}
        return [form_response $config $next $token $context $extra]
    } trap {WEB CORE} {message opts} - trap {WEB USER} {message opts} {
        set status [lindex [dict get $opts -errorcode] 2]
        set needsCaptcha -1
        if {$view eq "login" && $status == 401 && [info exists passwordCheck] && $passwordCheck} {
            set needsCaptcha 0
            if {[property $store login_captcha_after] > 0} {
                set failures [record_login_failure $config $context]
                set needsCaptcha [expr {$failures >= [property $store login_captcha_after] - 1}]
            }
        }
        return [form_error $config $view $token $context $fields [error_copy $context $opts] $status \
            [lindex [dict get $opts -errorcode] 3] $needsCaptcha]
    }
}
# Read the trusted client IP from server context.
proc ::ttrek::web::user::peer {context} {
    # Trusted server context only; do not trust X-Forwarded-For from the request.
    if {[dict exists $context addr]} {return [dict get $context addr]}
    return unknown
}

# Show the authenticated account overview.
proc ::ttrek::web::user::account {config request context params} {
    handle $config account {} 0 $request $context
}

# Handle the register account route.
proc ::ttrek::web::user::register {config request context params} {
    handle $config register ::ttrek::web::user::action_register 0 $request $context
}

# Handle the verify account route.
proc ::ttrek::web::user::verify {config request context params} {
    handle $config verify ::ttrek::web::user::action_verify 1 $request $context
}

# Handle the login account route.
proc ::ttrek::web::user::login {config request context params} {
    handle $config login ::ttrek::web::user::action_login 0 $request $context
}

# Handle the forgot account route.
proc ::ttrek::web::user::forgot {config request context params} {
    handle $config forgot ::ttrek::web::user::action_forgot 0 $request $context
}

# Handle the reset account route.
proc ::ttrek::web::user::reset {config request context params} {
    handle $config reset ::ttrek::web::user::action_reset 1 $request $context
}

# Handle the change password account route.
proc ::ttrek::web::user::change_password {config request context params} {
    handle $config change-password ::ttrek::web::user::action_change_password 0 $request $context
}

# Confirm and close the authenticated account.
proc ::ttrek::web::user::close_account {config request context params} {
    handle $config close-account ::ttrek::web::user::action_close_account 0 $request $context
}

# Handle the two factor account route.
proc ::ttrek::web::user::two_factor {config request context params} {
    handle $config two-factor ::ttrek::web::user::action_two_factor 1 $request $context
}

# Handle the two factor setup account route.
proc ::ttrek::web::user::two_factor_setup {config request context params} {
    handle $config two-factor/setup ::ttrek::web::user::action_two_factor_setup 0 $request $context
}

# Handle the two factor disable account route.
proc ::ttrek::web::user::two_factor_disable {config request context params} {
    handle $config two-factor/disable ::ttrek::web::user::action_two_factor_disable 0 $request $context
}

# Handle the logout account route.
proc ::ttrek::web::user::logout {config request context params} {
    handle $config logout ::ttrek::web::user::action_logout 0 $request $context
}

# Handle the profile account route.
proc ::ttrek::web::user::profile {config request context params} {
    handle $config profile ::ttrek::web::user::action_profile 0 $request $context
}

# Resend a challenge for the current registration or signed-in account.
proc ::ttrek::web::user::resend_verification {config request context params} {
    handle $config resend-verification ::ttrek::web::user::action_resend_verification 0 $request $context
}
