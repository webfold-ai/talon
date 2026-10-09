// web-errors.yar - YARA-form rules for the sangsec web pack, loaded with sangsec::lift_yara and
// referenced from rules/web/rules.json (SS-WEB-LIST-001, SS-WEB-ERR-001).
//
// They are ordinary YARA text, so they also compile in stock YARA, but only the subset that
// lift_yara understands (literal and /regex/ strings, `any of them`) is used. tregex supports no
// groups, so alternatives are separate strings.

rule web_directory_listing
{
    meta:
        description = "Auto-generated directory index page"
    strings:
        $apache_title = "<title>Index of /"
        $apache_h1    = "<h1>Index of /"
        $python       = "Directory listing for /"
        $iis          = "[To Parent Directory]"
        $parent       = ">Parent Directory</a>"
    condition:
        any of them
}

rule web_error_stack_trace
{
    meta:
        description = "Runtime stack trace or framework debug page in a response body"
    strings:
        $python      = "Traceback (most recent call last):"
        $java_frame  = /\bat [A-Za-z0-9_$.]+\([A-Za-z0-9_$]+\.java:[0-9]+\)/
        $java_exc    = "java.lang.NullPointerException"
        $php_fatal   = "Fatal error: Uncaught"
        $php_where   = /\bin \/[A-Za-z0-9_\/.-]+\.php on line [0-9]+/
        $aspnet      = "Server Error in '/' Application"
        $dotnet_line = /\.cs:line [0-9]+/
        $node_frame  = /\bat [A-Za-z0-9_$.<> ]+ \(\/[A-Za-z0-9_\/.@-]+\.js:[0-9]+:[0-9]+\)/
        $rails_route = "ActionController::RoutingError"
        $rails_sql   = "ActiveRecord::StatementInvalid"
        $django      = "You're seeing this error because you have DEBUG = True"
        $laravel     = "vendor/laravel/framework/src/Illuminate"
        $spring      = "Whitelabel Error Page"
    condition:
        any of them
}
