#
# Copyright Jerily LTD. All Rights Reserved.
# SPDX-FileCopyrightText: 2026 Neofytos Dimitriou (neo@jerily.cy)
#

# Register the package and load its dependencies.
package ifneeded ttrek-web-user 2.0.10 [list source [file join $dir library ttrek-web-user.tcl]]


package ifneeded ttrek-web-user::config 2.2 [list source [file join $dir library config.tcl]]
package ifneeded ttrek-web-user::request 1.0 [list source [file join $dir library request.tcl]]

# Locate the manifest without loading application services.
package ifneeded ttrek-web-user::manifest 2.0.10 [list apply {{dir} {
    package require ttrek-web-core 0.2.12
    ::ttrek::web::core::register ttrek-web-user $dir
    package provide ttrek-web-user::manifest 2.0.10
}} $dir]

package ifneeded ttrek-web-user::handler 1.2 [list source [file join $dir library handler.tcl]]
