#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Validate configuration and mount the account routes and templates.
proc ::ttrek::web::user::mount {router context} {
    set options [::ttrek::web::core::mount_options $context {-config prefix}]
    if {[dict exists $context platform accountOptions]} {
        set base [{*}[dict get $context platform accountOptions] [dict get $context project] [dict get $context origin] [dict get $context app]]
        foreach name [dict keys [dict getdef $options -secret_config {}]] {
            if {[dict exists $base -secret_config $name]} {error "Duplicate private account input"}
        }
        foreach key {-config -policy -secret_config} {
            if {[dict exists $options $key]} {
                dict set options $key [dict merge [dict getdef $base $key {}] [dict get $options $key]]
            }
        }
        set options [dict merge $base $options]
    }
    # A companion that can only be satisfied by collecting a name also
    # requires that the profile form keep a usable name on the account.
    foreach group [dict getdef $context app manifest inputRequirements ttrek-web-user {}] {
        if {[lsearch -not -regexp $group {^policy\.collect_(names|display_name)$}] >= 0} continue
        if {[dict getdef $options -store {}] ne {}} {
            # Apply the requirement to this mount's copy of a borrowed store.
            dict set options -store -config require_profile_name 1
            check_profile_policy [dict get $options -store -config]
        } else {
            dict set options -policy require_profile_name true
        }
        break
    }
    set config [prepare_mount {*}$options]
    if {[dict exists $context app metadata run]} {dict set config -preview-run [dict get $context app metadata run]}
    try {
        set auth [mount_configured $router $config]
        return [dict create service $auth connection [dict get $auth -store -connection] templates [dict getdef $auth -templates {}] \
            release [list ::ttrek::web::user::release $auth]]
    } on error {message opts} {
        release $config
        return -options $opts $message
    }
}

proc ::ttrek::web::user::initialize {policy db} {
    initdb $db [{*}$policy {}]
}

proc ::ttrek::web::user::launch {accountLaunch app metadata} {
    {*}$accountLaunch $app $metadata
}

# Validate the mount settings and prepare the resources used by its handlers.
proc ::ttrek::web::user::prepare_configured {config clientSecret} {
    variable root
    set supplied [dict get $config -config]
    set flows [flow_settings $supplied]
    set settings [::ttrek::web::core::options {prefix /user account_home {} verified_identity_callback {} email_enabled false email_from {} email_region {} email_queue_enabled false email_queue_url {} email_queue_callback {} enabled_flows password-login default_flow password-login login_after_email_verification false master_template {} templates {} template_renderer {} title Account issuer {} origin {} properties {} assets_url {} google_client_id {} google_redirect_uri {} validate_templates true} {*}[dict merge $supplied $flows]]
    if {![string is boolean -strict [dict get $settings login_after_email_verification]]} {error "login_after_email_verification must be a boolean"}
    dict set config -flows [split [dict get $flows enabled_flows] ,]
    dict set config -prefix [dict get $settings prefix]
    set store [dict get $config -store]
    if {$store eq {}} {error "-store is required"}
    set origin [dict get $settings origin]
    if {![regexp {^https?://[A-Za-z0-9.:-]+$} $origin] || ([property $store require_https_origin] && ![string match https://* $origin])} {
        error "origin must be the site's exact origin (HTTPS when require_https_origin is enabled)"
    }
    set prefix [string trimright [dict get $config -prefix] /]
    if {![regexp {^(/[A-Za-z0-9_-]+)+$} $prefix]} {error "mount prefix must be a non-root local path"}
    set home [dict get $settings account_home]
    if {$home ne {} && [safe_return_to $home] eq {}} {error "account_home must be a local URL"}
    dict set config -account-home [expr {$home eq {} ? $prefix : $home}]
    dict set settings properties account_home [list S [dict get $config -account-home]]
    dict set config -prefix $prefix
    if {[dict get $settings assets_url] eq {}} {dict set settings assets_url $prefix/_assets}
    dict set settings assets_url [string trimright [dict get $settings assets_url] /]
    dict set config -config $settings
    # Validate the label directly. Provisioning happens only with a user's
    # generated secret and account address during enrollment.
    if {[regexp {[:\x00-\x1f\x7f]} [dict get $settings issuer]]} {
        error "issuer cannot contain colons or control characters"
    }
    set name web_user_[string range [tag $store $prefix cookie] end-23 end]
    if {[property $store secure_cookies]} {set name __Host-$name}
    dict set config -cookie $name
    dict set config -session-cookie [::tsession::cookie::create -name $name -mac [dict get $store -mac] \
        -secure [property $store secure_cookies]]
    if {[dict get $settings template_renderer] eq {}} {
        dict set config -templates [prepare_templates $settings]
    }
    dict set config -operations [request_operations $store]
    validate_email_config $config
    set config [google_configure $config $clientSecret]
    set default [dict get $flows default_flow]
    if {![flow_enabled $config $default]} {set default [lindex [dict get $config -flows] 0]}
    dict set config -default-flow $default
    return $config
}

# Prepare account resources without changing the router.
proc ::ttrek::web::user::prepare_mount {args} {
    set options [::ttrek::web::core::options {-store {} -connection {} -policy {} -config {} -secret_config {} -layout-context {} -membership-providers {} -account-created {}} {*}$args]
    set config [mount_store $options]
    foreach option {-membership-providers -account-created} {
        if {[dict get $options $option] ne {}} {
            dict set config -store $option [dict get $options $option]
        }
        dict unset config $option
    }
    try {prepare_configured $config [dict getdef $options -secret_config google_client_secret {}]} on error {message opts} {
        release $config
        return -options $opts $message
    }
}

# Reserve the account paths, then register the enabled routes and native hooks.
proc ::ttrek::web::user::mount_configured {router config} {
    set manifest [::ttrek::web::core::manifest ttrek-web-user]
    set settings [dict get $config -config]
    dict set settings enabled_flows [join [dict get $config -flows] ,]
    set plan [::ttrek::web::core::route_plan $manifest [dict get $config -prefix] $config \
        $settings [dict get $config -store -config]]
    ::ttrek::web::core::install_component_routes $router
    ::ttrek::web::core::install $router $plan ::ttrek::web::user::request_dispatch
    return $config
}

# Prepare the exact host/package composition without opening storage or mounting
# routes. Production hosts may skip validation after checking their artifact.
proc ::ttrek::web::user::prepare_templates {{settings {}}} {
    package require jinja2
    variable root
    set settings [dict merge {master_template {} templates {} template_renderer {} validate_templates true} $settings]
    if {![string is boolean -strict [dict get $settings validate_templates]]} {error "validate_templates must be a boolean"}
    set templates [::ttrek::web::core::widget_templates]
    set files {layout-base.jinja layout-page.html.jinja form.html.jinja profile.html.jinja}
    # Layout resolution reserves every native name. Direct mount overrides
    # may still customize ordinary widgets, including signed-in navigation.
    set manifest [::ttrek::web::core::manifest ttrek-web-user]
    dict for {element widget} [dict get $manifest widgets elements] {
        set name [dict get $widget template]
        if {[dict exists $widget access permission] && [dict exists $settings templates $name]} {
            error "Cannot override reserved account widget template: $name"
        }
        lappend files $name
    }
    foreach filename [lsort -unique $files] {
        dict set templates $filename [::ttrek::web::core::read_text [file join $root templates $filename]]
    }
    if {[dict get $settings validate_templates]} {
        dict for {name text} $templates {::jinja2::validate $text -templates $templates -path $name}
    }
    # An explicit legacy master renders the package form in its body block.
    if {[dict get $settings master_template] ne {} || [dict exists $settings templates layout-page.html.jinja]} {
        set page [dict get $templates form.html.jinja]
        dict set templates form.html.jinja [string map [list layout-base.jinja layout-page.html.jinja {{% block content %}} {{% block body %}}] $page]
    }
    set templates [dict merge $templates [dict get $settings templates]]
    if {[dict get $settings master_template] ne {}} {dict set templates layout-page.html.jinja [dict get $settings master_template]}
    if {[dict get $settings validate_templates]} {
        dict for {name text} $templates {::jinja2::validate $text -templates $templates -path $name}
    }
    return $templates
}

# Hosts may render by name without supplying template strings in mount options.
proc ::ttrek::web::user::render_template {config name json} {
    set renderer [dict get $config -config template_renderer]
    if {$renderer ne {}} {return [{*}$renderer $name $json]}
    package require jinja2
    set templates [dict get $config -templates]
    ::jinja2::render [dict get $templates $name] $json -templates $templates -path $name
}
