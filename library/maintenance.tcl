#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Delete a bounded batch after the grace period, preserving renewed rows.
proc ::ttrek::web::user::prune_table {store table batch} {
    if {![string is integer -strict $batch] || $batch < 1 || $batch > 10000} {error "batch must be 1..10000"}
    set cutoff [expr {[clock seconds] - [property $store cleanup_grace_period]}]
    set expired [db_le [db_col expires] [db_value $cutoff -type bigint]]
    set query [db_limit [db_where [db_select $table] [db_and [predicate $store {}] $expired]] $batch]
    set count 0
    db_transaction [dict get $store -connection] {
        foreach row [dict get [db_execute [dict get $store -connection] $query] rows] {
            set id [dict get $row id]
            set removed [dict get [db_execute [dict get $store -connection] [db_where [db_delete $table] \
                [db_and [predicate $store [dict create id $id]] $expired]]] rowcount]
            incr count $removed
            if {$removed && $table eq "web_user_registrations"} {revoke $store $id}
        }
    }
    return $count
}

# Remove expired sessions and challenges from the shared SQL session table.
proc ::ttrek::web::user::prune_sessions {store {batch 500}} {prune_table $store tsession_sessions $batch}

# Remove expired pending credentials and their associated verification sessions.
proc ::ttrek::web::user::prune_registrations {store {batch 500}} {prune_table $store web_user_registrations $batch}

# Remove elapsed rate-limit and failed-login counting buckets.
proc ::ttrek::web::user::prune_limits {store {batch 500}} {prune_table $store web_user_limits $batch}

# Bound OAuth cleanup for every mount of this tenant, including disabled Google.
proc ::ttrek::web::user::prune_oauth {store {batch 500}} {
    dict set store -tenant [list web-user-google [dict get $store -tenant]]
    prune_table $store oauth2_records $batch
}

# Run one bounded maintenance pass and report counts for a host-owned scheduler.
proc ::ttrek::web::user::prune {store {batch 500}} {
    dict create registrations [prune_registrations $store $batch] \
        sessions [prune_sessions $store $batch] limits [prune_limits $store $batch] oauth [prune_oauth $store $batch]
}
