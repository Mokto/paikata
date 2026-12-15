#!/usr/bin/perl
use strict;
use warnings;
use CGI;
use DBI;
use HTML::Entities qw(encode_entities);

my $q = CGI->new;
my $dbh = DBI->connect('dbi:SQLite:dbname=app.db', '', '');
my $term = $q->param('q');
my $limit = int($q->param('limit') || 10);
my ($id) = $q->param('id') =~ /^(\d+)$/;

print $q->header('text/html');
# ruleid: perl-reflected-xss
print "<h1>Results for $term</h1>";
# ok: perl-reflected-xss
print "<h1>Results for " . encode_entities($term) . "</h1>";
# ok: perl-reflected-xss
print "<p>Limit $limit</p>";
# ok: perl-reflected-xss
print STDERR "search: $term\n";

# ruleid: perl-sql-injection
my $rows = $dbh->selectall_arrayref("SELECT * FROM items WHERE name LIKE '%$term%'");
# ok: perl-sql-injection
my $safe = $dbh->selectall_arrayref('SELECT * FROM items WHERE name LIKE ?', undef, "%$term%");
# ruleid: perl-sql-injection
$dbh->do('DELETE FROM items WHERE id = ' . $q->param('delete'));
# ok: perl-sql-injection
$dbh->do('DELETE FROM items WHERE id = ' . $dbh->quote($q->param('delete')));
# Interpolation into SQL is reported even for a validated value; use a placeholder.
# ruleid: perl-sql-injection
$dbh->do("UPDATE items SET seen = 1 WHERE id = $id");
# ruleid: perl-sql-injection
my $sth = $dbh->prepare(<<"SQL");
SELECT * FROM items WHERE owner = '$term'
SQL
# ok: perl-sql-injection
my $fixed = $dbh->prepare(<<'SQL');
SELECT * FROM items WHERE owner = ?
SQL

my $file = $q->param('file');
# ruleid: perl-path-traversal
open(my $fh, '<', "/srv/files/$file") or die;
# ok: perl-path-traversal
open(my $log, '<', '/var/log/app.log') or die;
# ruleid: perl-command-injection
system("convert /srv/files/$file /tmp/out.png");
# ok: perl-command-injection
system('convert', "/srv/files/$id.png", '/tmp/out.png');
# ruleid: perl-command-injection
my $listing = `ls -l /srv/files/$file`;
# ok: perl-command-injection
my $uptime = `uptime`;
# ruleid: perl-command-injection
open(my $pipe, "-|", "grep $term /srv/index.txt") or die;
# ruleid: perl-command-injection
open(LEGACY, $file);
# ruleid: perl-code-injection
eval "\$result = $term";
# ok: perl-code-injection
eval { risky($term) };
my $next = $q->param('next');
# ruleid: perl-open-redirect
print $q->redirect($next);
# ok: perl-open-redirect
print $q->redirect('/home');
