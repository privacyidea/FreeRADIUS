use strict;
use warnings;
use Test::More;
use File::Temp qw(tempfile);
use FindBin;
use HTTP::Response;
use JSON;
use LWP::UserAgent;
use Config::IniFiles;

our (%RAD_REQUEST, %RAD_REPLY, %RAD_CHECK, %RAD_CONFIG, %RAD_PERLCONF);
our ($cfg_file, $Config);
my @logs;
sub radiusd::radlog { push @logs, [@_]; }

my ($fh, $config_path) = tempfile(UNLINK => 1);
print $fh "[Default]\nURL = https://privacyidea.example.org/validate/check\nSSL_CHECK = true\n";
close $fh;
$RAD_PERLCONF{configfile} = $config_path;
my $loaded = do "$FindBin::Bin/../privacyidea_radius.pm";
die $@ if $@;
die "Could not load plugin: $!" unless defined($loaded);

sub configure {
    my ($mapping) = @_;
    open my $out, '>', $config_path or die $!;
    print $out "[Default]\nURL = https://privacyidea.example.org/validate/check\nSSL_CHECK = true\n";
    print $out "[RequestHeaders]\n$mapping\n" if defined($mapping);
    close $out;
    $cfg_file = Config::IniFiles->new(-file => $config_path);
    die "Invalid test configuration" unless $cfg_file;
}

sub headers_for {
    my ($attributes) = @_;
    my $ua = LWP::UserAgent->new;
    $ua->agent('FreeRADIUS');
    add_request_headers($ua, $cfg_file, $attributes);
    return $ua->default_headers;
}

subtest 'opt-in mapping and request isolation' => sub {
    configure(undef);
    is(headers_for({'NAS-Identifier' => 'VPN'})->header('X-Application'), undef, 'disabled by default');
    configure("X-Application = NAS-Identifier\nX-Called = Called-Station-Id");
    my $headers = headers_for({'NAS-Identifier' => 'Corporate VPN', 'Called-Station-Id' => 'vpn.example.org'});
    is($headers->header('X-Application'), 'Corporate VPN', 'selected NAS attribute forwarded');
    is($headers->header('X-Called'), 'vpn.example.org', 'second selected attribute forwarded');
    is($headers->header('NAS-Identifier'), undef, 'unmapped header absent');
    is(headers_for({})->header('X-Application'), undef, 'next request does not retain previous headers');
    is(headers_for({'NAS-Identifier' => 0})->header('X-Application'), '0', 'zero is a valid value');
    my $ua = LWP::UserAgent->new;
    add_request_headers($ua, undef, {});
    is($ua->default_header('X-Application'), undef, 'missing configuration is supported');
};

subtest 'unsafe values and protected headers' => sub {
    configure('X-Application = NAS-Identifier');
    for my $value ("VPN\r\nX-Injected: yes", "VPN\n", "VPN\0", "VPN\t", "VPN\x7f", "VPN\x{100}", ['VPN', 'Other'], undef) {
        is(headers_for({'NAS-Identifier' => $value})->header('X-Application'), undef, 'unsafe or multivalued attribute omitted');
    }
    for my $name ('Bad Header', 'Bad:Header', 'Host', 'authorization', 'Proxy-Authorization', 'Cookie',
                  'Content-Length', 'Content-Type', 'Transfer-Encoding', 'Connection', 'User-Agent',
                  'user-agent', 'USER-AGENT', 'User_Agent', 'USER_AGENT', 'Content_Length', 'Content_Type') {
        configure("$name = NAS-Identifier");
        my $headers = headers_for({'NAS-Identifier' => 'private-value'});
        is_deeply([grep { lc($_) ne 'user-agent' } $headers->header_field_names], [],
                  'invalid or reserved header rejected');
        is($headers->header('User-Agent'), 'FreeRADIUS', 'protected user agent preserved');
    }
    unlike(join(' ', map { $_->[1] } @logs), qr/private-value|X-Injected/, 'logs do not contain attribute values');
};

subtest 'enabled configuration example' => sub {
    my $example = Config::IniFiles->new(-file => "$FindBin::Bin/../config/rlm_perl-push-headers.ini");
    ok($example, 'example parses with the actual INI parser');
    my $ua = LWP::UserAgent->new;
    add_request_headers($ua, $example, {'NAS-Identifier' => 'Corporate-VPN', 'Called-Station-Id' => 'vpn.example.org'});
    is($ua->default_header('X-Application'), 'Corporate-VPN', 'example forwards application name');
    is($ua->default_header('X-RADIUS-Called-Station-Id'), 'vpn.example.org', 'example forwards called station');
};

subtest 'actual HTTP request and RADIUS challenge round trip' => sub {
    configure('X-Application = NAS-Identifier');
    %RAD_REQUEST = ('User-Name' => 'alice', 'User-Password' => 'pin', 'NAS-IP-Address' => '192.0.2.10',
                    'NAS-Identifier' => 'Corporate-VPN');
    %RAD_CONFIG = ('Auth-Type' => 'perl');
    my @requests;
    my @responses = (
        {result => {status => JSON::true, value => JSON::false},
         detail => {transaction_id => '1234567890', message => 'Confirm on your phone'}},
        {result => {status => JSON::true, value => JSON::true}, detail => {}},
    );
    no warnings 'redefine';
    local *LWP::UserAgent::request = sub {
        my ($ua, $request) = @_;
        $ua->prepare_request($request);
        push @requests, $request;
        return HTTP::Response->new(200, 'OK', ['Content-Type' => 'application/json'], JSON::encode_json(shift @responses));
    };
    is(authenticate(), RLM_MODULE_HANDLED(), 'first response remains a RADIUS challenge');
    is($RAD_REPLY{State}, '1234567890', 'transaction id becomes State');
    is($RAD_CHECK{'Response-Packet-Type'}, 'Access-Challenge', 'challenge response type preserved');
    is($requests[0]->header('X-Application'), 'Corporate-VPN', 'header present on built HTTP request');
    is($requests[0]->header('User-Agent'), 'FreeRADIUS', 'existing user agent preserved');
    like($requests[0]->header('Content-Type'), qr{application/x-www-form-urlencoded}, 'POST encoding preserved');
    like($requests[0]->content, qr/(?:^|&)client=192\.0\.2\.10(?:&|$)/, 'existing client parameter preserved');
    unlike($requests[0]->content, qr/NAS-Identifier|Corporate-VPN/, 'metadata is sent as a header');
    $RAD_REQUEST{State} = '0x' . unpack('H*', $RAD_REPLY{State});
    delete $RAD_REQUEST{'NAS-Identifier'};
    %RAD_REPLY = ();
    %RAD_CHECK = ();
    is(authenticate(), RLM_MODULE_OK(), 'confirmed continuation still succeeds');
    like($requests[1]->content, qr/(?:^|&)state=1234567890(?:&|$)/, 'State forwarded to privacyIDEA');
    is($requests[1]->header('X-Application'), undef, 'header absent when next request omits attribute');
};

done_testing;
