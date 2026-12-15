use Mojolicious::Lite;
use LWP::UserAgent;
use IO::Socket::SSL;
use XML::LibXML;

# ruleid: perl-hardcoded-secret
app->secrets(['correct horse battery staple']);
# ok: perl-hardcoded-secret
app->secrets([$ENV{MOJO_SECRET}]);

# ruleid: perl-tls-verification-disabled
my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });
# ok: perl-tls-verification-disabled
my $verified = LWP::UserAgent->new(ssl_opts => { verify_hostname => 1, SSL_ca_file => '/etc/ssl/ca.pem' });
# ruleid: perl-tls-verification-disabled
my $socket = IO::Socket::SSL->new(PeerHost => 'example.invalid', SSL_verify_mode => SSL_VERIFY_NONE);
# ruleid: perl-tls-verification-disabled
my $tiny = HTTP::Tiny->new(verify_SSL => 0);
# ruleid: perl-tls-verification-disabled
my $mojo = Mojo::UserAgent->new->insecure(1);
# ruleid: perl-tls-verification-disabled
$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = 0;
# ok: perl-tls-verification-disabled
$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = 1;

# ruleid: perl-xml-external-entities
my $parser = XML::LibXML->new(expand_entities => 1);
# ok: perl-xml-external-entities
my $hardened = XML::LibXML->new(expand_entities => 0, load_ext_dtd => 0, no_network => 1);

get '/files' => sub {
    my $c = shift;
    my $name = $c->param('name');
    # ruleid: perl-path-traversal
    $c->reply->file("/srv/$name") if unlink("/srv/cache/$name");
    # ok: perl-path-traversal
    unlink('/srv/cache/index');
    $c->render(json => {ok => 1});
};

app->start;
