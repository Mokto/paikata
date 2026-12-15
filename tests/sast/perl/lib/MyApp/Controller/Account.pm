package MyApp::Controller::Account;
use Mojo::Base 'Mojolicious::Controller';
use Digest::MD5 qw(md5_hex);
use Digest::SHA qw(sha256_hex);
use Storable qw(thaw);
use File::Temp qw(mktemp);

sub show {
    my $c = shift;
    my $name = $c->param('name');
    # ruleid: perl-reflected-xss
    $c->render(text => "Hello $name");
    # ok: perl-reflected-xss
    $c->render(template => 'account/show', name => $name);
    # ruleid: perl-code-injection
    $c->render(inline => "<%= '$name' %>");
    # ruleid: perl-open-redirect
    $c->redirect_to($c->req->param('return'));
    # ok: perl-open-redirect
    $c->redirect_to('account_show');
    # ruleid: perl-code-injection
    require $c->param('plugin');
}

sub store {
    my ($self, $user, $password) = @_;
    # ruleid: perl-password-fast-hash, perl-weak-hash
    $user->{hash} = md5_hex($password);
    # ruleid: perl-password-fast-hash
    $user->{sha} = sha256_hex($user->{password});
    # ruleid: perl-weak-hash
    my $etag = md5_hex($user->{bio});
    # ok: perl-weak-hash, perl-password-fast-hash
    my $digest = sha256_hex($user->{bio});
    # ruleid: perl-insecure-random
    my $reset_token = join '', map { int(rand(16)) } 1 .. 32;
    # ok: perl-insecure-random
    my $jitter = rand(5);
    # ruleid: perl-unsafe-deserialization
    my $prefs = thaw($user->{blob});
    # ok: perl-unsafe-deserialization
    my $frozen = Storable::freeze($user->{prefs});
    # ruleid: perl-insecure-temp-file
    my $tmp = mktemp('/tmp/accountXXXXX');
    # ok: perl-insecure-temp-file
    my ($fh, $path) = File::Temp::tempfile();
    return [$etag, $digest, $reset_token, $jitter, $prefs, $frozen, $tmp, $fh, $path];
}

sub cookie {
    my $c = shift;
    # ruleid: perl-cookie-insecure
    $c->cookie(sid => $c->session('id'), {secure => 0, httponly => 1});
    # ok: perl-cookie-insecure
    $c->cookie(sid => $c->session('id'), {secure => 1, httponly => 1});
}

1;
