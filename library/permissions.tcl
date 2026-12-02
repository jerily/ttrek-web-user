# Configuration is authoritative for one tenant. Membership uses the same keyed
# email index as accounts, so it also covers people who register after a sync.

# Explicit initialization/maintenance API. Validate everything before changing
# rows, then replace the tenant's membership and grants atomically. No plaintext
# email addresses are stored in the authorization tables.
proc ::ttrek::web::user::sync_access {store groups permissions} {
    set config [access_config $groups $permissions]
    set memberships {}
    dict for {group addresses} [dict get $config groups] {
        foreach address $addresses {
            lappend memberships [dict create group_name $group email_key [email_key $store $address]]
        }
    }
    set grants {}
    dict for {group names} [dict get $config permissions] {
        foreach name $names {lappend grants [dict create group_name $group permission $name]}
    }
    db_transaction [dict get $store -connection] {
        foreach table {web_user_member_assignments web_user_group_permissions web_user_group_members web_user_groups} {remove $store $table {}}
        foreach group [dict keys [dict get $config groups]] {insert $store web_user_groups [dict create group_name $group]}
        foreach membership $memberships {insert $store web_user_group_members $membership}
        foreach grant $grants {insert $store web_user_group_permissions $grant}
    }
    dict create groups [dict size [dict get $config groups]] memberships [llength $memberships] permissions [llength $grants]
}

# Read current account state and grants, rather than trusting permissions copied
# into a session. Revocation therefore takes effect on the next request.
proc ::ttrek::web::user::groups {store uid} {
    if {$uid eq {}} {return {}}
    set user [user_by_id $store $uid]
    if {$user eq {} || ![dict get $user active] || ![dict get $user verified]} {return {}}
    set result {}
    foreach row [rows $store web_user_group_members [dict create email_key [dict get $user email_key]]] {
        lappend result [dict get $row group_name]
    }
    foreach row [rows $store web_user_member_assignments [dict create uid $uid]] {
        lappend result [dict get $row group_name]
    }
    return [lsort -unique $result]
}

proc ::ttrek::web::user::permissions {store uid} {
    if {$uid eq {}} {return {}}
    set query [db_join [db_select [db_table web_user_users -as u] -expr {p.permission}] \
        [db_table web_user_group_permissions -as p] -expr {u.tenant = p.tenant}]
    set query [db_join $query [db_table web_user_group_members -as m] \
        -expr {u.tenant = m.tenant AND u.email_key = m.email_key AND p.group_name = m.group_name} -type left]
    set query [db_join $query [db_table web_user_member_assignments -as a] \
        -expr {u.tenant = a.tenant AND u.id = a.uid AND p.group_name = a.group_name} -type left]
    set query [db_where $query [db_and [db_expr {m.group_name IS NOT NULL OR a.group_name IS NOT NULL}] \
        [db_eq [db_col tenant -table u] [db_value [dict get $store -tenant] -type text]] \
        [db_eq [db_col id -table u] [db_value $uid -type text]] \
        [db_eq [db_col active -table u] [db_value 1 -type integer]] \
        [db_eq [db_col verified -table u] [db_value 1 -type integer]]]]
    set result [db_execute [dict get $store -connection] [db_distinct $query true]]
    lsort [lmap row [dict get $result rows] {dict get $row permission}]
}

proc ::ttrek::web::user::has_permission {store uid permission} {
    permission_granted [permissions $store $uid] $permission
}

# Write an account assignment after the host has authorized the actor and the groups.
proc ::ttrek::web::user::assign_group {store allowed operation group uid} {
    if {$group ni $allowed || $group eq "admin" || [user_by_id $store $uid] eq {}} {
        throw {TTREK DATA 404} "Unknown group or account."
    }
    set key [dict create group_name $group uid $uid]
    switch -- $operation {
        add_group_member {
            if {[one $store web_user_member_assignments $key] eq {}} {
                try {
                    db_transaction [dict get $store -connection] {insert $store web_user_member_assignments $key}
                } on error {message options} {
                    if {[one $store web_user_member_assignments $key] eq {}} {return -options $options $message}
                }
            }
        }
        remove_group_member {remove $store web_user_member_assignments $key}
        default {throw {TTREK DATA 422} "Unknown group operation."}
    }
    return {}
}
