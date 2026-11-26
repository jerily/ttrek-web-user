namespace eval ::ttrek::web::user {}

proc ::ttrek::web::user::safe_interp_accounts {prefix enabled operation returnTo} {
    if {$operation ne "google_login"} {return -code error -errorcode {TTREK DATA 400} "Unknown accounts operation."}
    package require ttrek-web-user
    if {[::ttrek::web::user::safe_return_to $returnTo] eq {}} {return -code error -errorcode {TTREK DATA 422} "Expected a local return path."}
    set url {}
    set available [{*}$enabled]
    if {$available} {set url "$prefix/login[::ttrek::web::user::return_query $returnTo]"}
    return [dict create enabled $available login_url $url]
}

package provide ttrek-web-user::handler 1.0
