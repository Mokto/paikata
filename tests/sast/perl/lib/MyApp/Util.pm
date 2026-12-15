package MyApp::Util;
use strict;

sub run_local {
    my ($cmd) = @_;
    # ok: perl-command-injection
    return system($cmd);
}

sub greet {
    my ($name) = @_;
    # A request value passed in as an argument is not followed across subroutines.
    # ok: perl-reflected-xss
    print "Hello $name";
}

1;
