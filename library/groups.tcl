# All policy writers serialize on the same tenant row. The revision also keeps a
# form opened before a deployment or another administrator's edit from overwriting it.
proc ::ttrek::web::user::lock_access {store} {
    db_increment [dict get $store -connection] web_user_access_revisions [dict create tenant [dict get $store -tenant]] revision -types {tenant text}
}

proc ::ttrek::web::user::apply_grant_overrides {store group} {
    if {$group eq "admin"} return
    set key [dict create group_name $group]
    foreach row [rows $store web_user_grant_overrides $key] {
        set grant [dict merge $key [dict create permission [dict get $row permission]]]
        remove $store web_user_group_permissions $grant
        if {[dict get $row decision] eq "grant"} {insert $store web_user_group_permissions $grant}
    }
}

# Namespace grants can only be delegated by someone holding that namespace
# or an enclosing wildcard. A concrete permission cannot authorize a namespace.
proc ::ttrek::web::user::may_delegate {grants permission} {
    if {"*" in $grants || $permission in $grants} {return true}
    if {[string match {*.*} $permission] && [string range $permission end-1 end] eq ".*"} {
        set stem [string range $permission 0 end-2]
        foreach grant $grants {
            if {[string range $grant end-1 end] eq ".*" && [string first "[string range $grant 0 end-1]" "$stem."] == 0} {return true}
        }
        return false
    }
    if {$permission eq "*"} {return false}
    permission_granted $grants $permission
}

proc ::ttrek::web::user::manage_groups {mount properties request context} {
    set store [dict get $mount -store]
    set revision [dict getdef [one $store web_user_access_revisions {}] revision 0]
    set grants {}
    foreach grant [rows $store web_user_group_permissions] {dict lappend grants [dict get $grant group_name] [dict get $grant permission]}
    set owned [lmap row [rows $store web_user_ui_groups] {dict get $row group_name}]
    set names [lsort [lmap row [rows $store web_user_groups] {dict get $row group_name}]]
    set entries {}
    foreach name $names {
        set fields [text_fields [dict create name $name]]
        dict set fields reserved [list BOOL [expr {$name eq "admin"}]]
        dict set fields owned [list BOOL [expr {$name in $owned}]]
        dict set fields grants [list L [lmap p [lsort [dict getdef $grants $name {}]] {list S $p}]]
        lappend entries [list M $fields]
    }
    set target [dict getdef $context placement_href [dict get $request path]]
    set token [cookie_token $mount $request]
    set fields [text_fields [dict create submit [dict get $mount -prefix]/groups/update revision $revision \
        return_to $target csrf [tag $store [list $token $target] group_form]]]
    dict set fields groups [list L $entries]
    return [dict merge [page_copy $context] $fields]
}

# Trusted callers authorize the creation and hold the tenant access lock.
# A new runtime group has no members or permissions.
proc ::ttrek::web::user::create_empty_group {store group} {
    if {![regexp {^[a-z][a-z0-9_-]{0,63}$} $group] || $group eq "admin"} {fail_message 403 group_not_editable}
    set key [dict create group_name $group]
    insert $store web_user_groups $key
    insert $store web_user_ui_groups $key
}

proc ::ttrek::web::user::change_group {store actor form} {
    set group [dict getdef $form group {}]
    if {![regexp {^[a-z][a-z0-9_-]{0,63}$} $group] || $group eq "admin"} {fail_message 403 group_not_editable}
    set key [dict create group_name $group]
    set operation [dict getdef $form operation {}]
    set grants [permissions $store $actor]
    if {![permission_granted $grants groups.permissions.manage]} {fail_message 403 group_not_editable}
    set exists [expr {[one $store web_user_groups $key] ne {}}]
    if {$operation eq "create"} {
        if {$exists} {fail_message 409 group_exists}
        create_empty_group $store $group
        return
    }
    if {!$exists} {fail_message 404 group_not_found}
    if {$operation in {grant revoke}} {
        set perm [dict getdef $form permission {}]
        if {[string length $perm] > 128 || ($perm ne "*" && ![regexp {^[a-z][a-z0-9_.:-]*(?:\.\*)?$} $perm])} {
            fail_message 400 invalid_permission
        }
        if {($perm eq "*" && $operation eq "grant") || ![may_delegate $grants $perm]} {fail_message 403 grant_not_delegable}
        dict set key permission $perm
        remove $store web_user_grant_overrides $key
        insert $store web_user_grant_overrides [dict merge $key [dict create decision $operation]]
        remove $store web_user_group_permissions $key
        if {$operation eq "grant"} {insert $store web_user_group_permissions $key}
        return
    }
    foreach row [rows $store web_user_group_permissions $key] {
        if {![may_delegate $grants [dict get $row permission]]} {fail_message 403 grant_not_delegable}
    }
    switch -- $operation {
        delete {
            if {[one $store web_user_ui_groups $key] eq {}} {fail_message 403 group_not_editable}
            remove_group_assignments $store $group
            foreach table {web_user_group_permissions web_user_grant_overrides web_user_ui_groups web_user_groups} {remove $store $table $key}
        }
        add_group_member - remove_group_member {
            set member [user_by_email $store [email [dict getdef $form email {}]]]
            if {$member eq {}} {fail_message 404 group_member_not_found}
            assign_group $store [list $group] $operation $group [dict get $member id] $actor
        }
        default {fail_message 400 invalid_form}
    }
}

proc ::ttrek::web::user::update_groups {mount request context params} {
    try {
        set store [dict get $mount -store]
        set user [current_user $mount $request $context]
        if {$user eq {}} {return [sign_in_redirect $mount $request]}
        set form [::ttrek::web::core::form $request 4096]
        set target [safe_return_to [dict getdef $form return_to {}]]
        if {$target eq {}} {fail_message 400 invalid_form}
        set token [cookie_token $mount $request]
        if {![same_origin $mount $request] || ![verify_tag $store [dict getdef $form csrf {}] [list $token $target] group_form]} {
            fail_message 403 reload_form_csrf
        }
        set revision [dict getdef $form revision {}]
        if {![regexp {^(0|[1-9][0-9]{0,18})$} $revision]} {fail_message 400 invalid_form}
        db_transaction [dict get $store -connection] {
            if {[dict exists $context group_write_guard]} {{*}[dict get $context group_write_guard]}
            set next [lock_access $store]
            if {![has_permission $store [dict get $user id] groups.permissions.manage]} {fail_message 403 group_not_editable}
            dict for {point console} [dict getdef $context placement_plan consoles {}] {
                if {($target eq [dict get $console prefix] || [string first "[dict get $console prefix]/" $target] == 0) &&
                    ![widget_access $mount [dict get $console access] $request $context]} {fail_message 403 group_not_editable}
            }
            if {$revision != $next - 1} {fail_message 409 group_changed}
            change_group $store [dict get $user id] $form
            if {[dict exists $context group_write_guard]} {{*}[dict get $context group_write_guard]}
        }
        set response [::ttrek::web::core::response 303 {}]
        dict set response headers Location $target
        return $response
    } trap {WEB USER} {message options} - trap {WEB CORE} {message options} {
        return [::ttrek::web::core::response [lindex [dict get $options -errorcode] 2] [error_copy $context $options] text/plain]
    }
}

proc ::ttrek::web::user::list_groups {store uid} {
    if {![has_permission $store $uid groups.permissions.manage]} {return [groups $store $uid]}
    return [lsort [lmap row [rows $store web_user_groups] {dict get $row group_name}]]
}

proc ::ttrek::web::user::manage_named_group {store uid operation name} {
    db_transaction [dict get $store -connection] {
        lock_access $store
        try {
            change_group $store $uid [dict create operation $operation group $name]
        } trap {WEB USER} {message options} {
            throw [list TTREK DATA [lindex [dict get $options -errorcode] 2]] $message
        }
    }
    return $name
}
