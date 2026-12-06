#!/usr/bin/env perl
# logparse.pl — parse web server access logs for http -> https statistics.
#
# Usage:
#   perl logparse.pl access.log [more.log ...]
#   zcat access.log.gz | perl logparse.pl -
#
# Counts plain-HTTP hits vs HTTPS hits, and how many HTTP requests were
# answered with a redirect to HTTPS (301/302/307/308 with an https Location
# is not visible in the combined format, so we report status codes).
# Works with Apache/Nginx combined log format; other fields are ignored.
use strict;
use warnings;

my @files = @ARGV ? @ARGV : ('-');
my ($total, $http, $https, %http_status, %https_status) = (0, 0, 0, (), ());

for my $file (@files) {
    my $fh;
    if ($file eq '-') {
        $fh = \*STDIN;
    } elsif ($file =~ /\.gz$/) {
        open($fh, '-|', 'zcat', $file) or die "cannot zcat $file: $!";
    } else {
        open($fh, '<', $file) or die "cannot open $file: $!";
    }
    while (my $line = <$fh>) {
        # Combined:  host - user [time] "METHOD proto://host/path HTTP/x" status ...
        # The request field may be "-" or a bare path; capture protocol if present.
        next unless $line =~ /"(\S+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})\b/;
        my ($method, $request, $status) = ($1, $2, $3);
        $total++;
        if ($request =~ m{^https://}) {
            $https++;
            $https_status{$status}++;
        } elsif ($request =~ m{^http://}) {
            $http++;
            $http_status{$status}++;
        } else {
            # Bare-path request: scheme unknown from this line alone.
            $http_status{"unknown-scheme:$status"}++;
        }
    }
    close($fh) if $file ne '-';
}

sub pct {
    my ($n) = @_;
    return $total ? sprintf("%.1f%%", 100 * $n / $total) : "0.0%";
}

print "WebSentinel logparse — http -> https statistics\n";
print "Total requests parsed : $total\n";
print "HTTP (absolute URI)   : $http (" . pct($http) . ")\n";
print "HTTPS (absolute URI)  : $https (" . pct($https) . ")\n";
print "\nHTTP responses by status (301/302/307/308 = redirect, check Location):\n";
for my $code (sort keys %http_status) {
    print "  $code : $http_status{$code}\n";
}
print "\nHTTPS responses by status:\n";
for my $code (sort keys %https_status) {
    print "  $code : $https_status{$code}\n";
}
my $redirects = 0;
$redirects += $http_status{$_} || 0 for qw(301 302 307 308);
print "\nHTTP -> redirect responses: $redirects"
    . ($http ? sprintf(" (%.1f%% of HTTP hits)", 100 * $redirects / $http) : "")
    . "\n";
