#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Differential test for hardware-accelerated vs. portable C crypto paths.
# Masks OPENSSL_s390xcap (s390x/s390xzos) or OPENSSL_ia32cap (x86/x86_64) on the
# fallback pass; non-masked targets run only the accelerated cpacf_diff_test.
# Subtests: (1) cpacf_diff_test hw (digests, XOFs, AES, GCM/CCM, KATs), (2) sw
# vs. hw diff, (3) openssl(1) CLI sweep (dgst/hmac/enc/mac/EdDSA/ECDH/ECDSA x-verify).

use strict;
use warnings;

use File::Compare qw(compare);
use File::Path qw(make_path);
use File::Spec::Functions qw(catfile);
use OpenSSL::Test qw(:DEFAULT bldtop_dir srctop_dir);
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_cpacf_diff");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');
use configdata;

my $asm_arch = $target{asm_arch} // '';
my ($mask_var, $mask_val);
if (!disabled('asm')) {
    if ($asm_arch eq 's390x' || $asm_arch eq 's390xzos') {
        $mask_var = 'OPENSSL_s390xcap';
        $mask_val = 'kimd:0:0;klmd:0:0;km:0:0;kmc:0:0;kmac:0:0;kmctr:0:0;'
                  . 'kmo:0:0;kmf:0:0;kma:0:0;pcc:0:0;kdsa:0:0';
    } elsif ($asm_arch eq 'x86' || $asm_arch eq 'x86_64') {
        $mask_var = 'OPENSSL_ia32cap';
        $mask_val = '0:0';
    }
}

my $has_mask = defined $mask_var;

plan tests => $has_mask ? 3 : 1;

ok(run(test(["cpacf_diff_test"], stdout => "cdiff.hw")),
   "cpacf_diff_test accelerated run");

if ($has_mask) {
    subtest "cpacf_diff_test differential comparison ($mask_var)" => sub {
        plan tests => 2;

        local $ENV{$mask_var} = $mask_val;
        ok(run(test(["cpacf_diff_test"], stdout => "cdiff.sw")),
           "cpacf_diff_test software fallback run");
        is(compare("cdiff.hw", "cdiff.sw"), 0,
           "cpacf_diff_test accelerated and software outputs match");
    };

    subtest "openssl(1) CLI differential sweep ($mask_var)" => sub {
        my @sizes = (0, 1, 15, 16, 17, 63, 64, 65, 255, 256,
                     4095, 4096, 4097, 65536, 1048576, 8388608);
        my @few_sizes = (0, 17, 4096, 1048576, 8388608);
        my @blk_sizes = (0, 16, 64, 256, 4096, 1048576, 8388608);

        my @dgst_algs = qw(sha1 sha224 sha256 sha384 sha512
                           sha3-224 sha3-256 sha3-384 sha3-512);
        my @xof_algs  = qw(shake128 shake256);
        my @hmac_algs = qw(sha1 sha256 sha512 sha3-256);
        my @ecx_algs  = (!disabled('ec') && !disabled('ecx'))
                        ? qw(ED25519 ED448 X25519 X448) : ();
        my @ec_curves = !disabled('ec')
                        ? qw(prime256v1 secp384r1 secp521r1) : ();

        my $key128 = '000102030405060708090a0b0c0d0e0f';
        my %keys = (
            128 => $key128,
            192 => $key128 . '0011223344556677',
            256 => $key128 . '00112233445566778899aabbccddeeff',
        );
        my $iv128 = 'f0e1d2c3b4a5968778695a4b3c2d1e0f';

        plan tests => 3 + 2 * scalar(@ec_curves);

        make_path('data', 'keys', 'hw', 'sw', 'sig/hw', 'sig/sw');

        foreach my $n (@sizes) {
            my $path = catfile('data', "$n");
            if ($n == 0) {
                open my $fh, '>', $path or die "open $path: $!";
                close $fh;
            } else {
                die "openssl rand $n failed"
                    unless run(app(["openssl", "rand", "-out", $path, "$n"]));
            }
        }

        foreach my $a (@ecx_algs) {
            my $key = catfile('keys', "$a.key");
            my $pub = catfile('keys', "$a.pub");
            die "genpkey $a failed"
                unless run(app(["openssl", "genpkey", "-algorithm", $a,
                                "-out", $key]))
                    && run(app(["openssl", "pkey", "-in", $key,
                                "-pubout", "-out", $pub]));
        }
        foreach my $a (grep { /^X/ } @ecx_algs) {
            my $key = catfile('keys', "$a-peer.key");
            my $pub = catfile('keys', "$a-peer.pub");
            die "genpkey $a peer failed"
                unless run(app(["openssl", "genpkey", "-algorithm", $a,
                                "-out", $key]))
                    && run(app(["openssl", "pkey", "-in", $key,
                                "-pubout", "-out", $pub]));
        }
        foreach my $c (@ec_curves) {
            foreach my $w (qw(a b)) {
                my $key = catfile('keys', "$c-$w.key");
                my $pub = catfile('keys', "$c-$w.pub");
                die "genpkey EC $c failed"
                    unless run(app(["openssl", "genpkey", "-algorithm", "EC",
                                    "-pkeyopt", "group:$c", "-out", $key]))
                        && run(app(["openssl", "pkey", "-in", $key,
                                    "-pubout", "-out", $pub]));
            }
            die "ecdsa fixture sign $c failed"
                unless run(app(["openssl", "pkeyutl", "-sign",
                                "-inkey", catfile('keys', "$c-a.key"),
                                "-rawin", "-digest", "sha256",
                                "-in", catfile('data', '256'),
                                "-out", catfile('keys', "$c.sig")]));
        }

        my $sweep = sub {
            my ($tag) = @_;
            my $outdir = $tag;
            my $sigdir = catfile('sig', $tag);

            foreach my $alg (@dgst_algs) {
                foreach my $n (@sizes) {
                    return 0 unless run(app(["openssl", "dgst", "-$alg",
                                             catfile('data', "$n")],
                                            stdout => catfile($outdir, "dgst-$alg-$n")));
                }
            }
            foreach my $alg (@xof_algs) {
                foreach my $n (@few_sizes) {
                    foreach my $xoflen (32, 200) {
                        return 0 unless run(app(["openssl", "dgst", "-$alg",
                                                 "-xoflen", "$xoflen",
                                                 catfile('data', "$n")],
                                                stdout => catfile($outdir, "xof-$alg-$n-$xoflen")));
                    }
                }
            }
            foreach my $alg (@hmac_algs) {
                foreach my $n (@few_sizes) {
                    return 0 unless run(app(["openssl", "dgst", "-$alg",
                                             "-hmac", "secret",
                                             catfile('data', "$n")],
                                            stdout => catfile($outdir, "hmac-$alg-$n")));
                }
            }
            foreach my $kb (128, 192, 256) {
                my $k = $keys{$kb};
                foreach my $mode (qw(ecb cbc)) {
                    foreach my $n (@blk_sizes) {
                        my @iv = $mode eq 'ecb' ? () : ("-iv", $iv128);
                        return 0 unless run(app(["openssl", "enc",
                                                 "-aes-$kb-$mode", "-K", $k,
                                                 @iv, "-nopad",
                                                 "-in", catfile('data', "$n"),
                                                 "-out", "o.bin"]))
                                     && run(app(["openssl", "dgst", "-sha256", "o.bin"],
                                                stdout => catfile($outdir, "enc-$kb-$mode-$n")));
                    }
                }
                foreach my $mode (qw(ctr ofb cfb cfb8)) {
                    foreach my $n (@few_sizes) {
                        return 0 unless run(app(["openssl", "enc",
                                                 "-aes-$kb-$mode", "-K", $k,
                                                 "-iv", $iv128,
                                                 "-in", catfile('data', "$n"),
                                                 "-out", "o.bin"]))
                                     && run(app(["openssl", "dgst", "-sha256", "o.bin"],
                                                stdout => catfile($outdir, "enc-$kb-$mode-$n")));
                    }
                }
                foreach my $n (@few_sizes) {
                    return 0 unless run(app(["openssl", "mac",
                                             "-cipher", "aes-$kb-cbc",
                                             "-macopt", "hexkey:$k",
                                             "-in", catfile('data', "$n"),
                                             "CMAC"],
                                            stdout => catfile($outdir, "cmac-$kb-$n")))
                                 && run(app(["openssl", "mac",
                                             "-cipher", "aes-$kb-gcm",
                                             "-macopt", "hexkey:$k",
                                             "-macopt", "hexiv:000102030405060708090a0b",
                                             "-in", catfile('data', "$n"),
                                             "GMAC"],
                                            stdout => catfile($outdir, "gmac-$kb-$n")));
                }
            }
            foreach my $a (grep { /^ED/ } @ecx_algs) {
                foreach my $n (@few_sizes) {
                    return 0 unless run(app(["openssl", "pkeyutl", "-sign",
                                             "-inkey", catfile('keys', "$a.key"),
                                             "-rawin",
                                             "-in", catfile('data', "$n"),
                                             "-out", "s.bin"]))
                                 && run(app(["openssl", "dgst", "-sha256", "s.bin"],
                                            stdout => catfile($outdir, "eddsa-$a-$n")))
                                 && run(app(["openssl", "pkeyutl", "-verify",
                                             "-pubin",
                                             "-inkey", catfile('keys', "$a.pub"),
                                             "-rawin",
                                             "-in", catfile('data', "$n"),
                                             "-sigfile", "s.bin"]));
                }
            }
            foreach my $a (grep { /^X/ } @ecx_algs) {
                return 0 unless run(app(["openssl", "pkeyutl", "-derive",
                                         "-inkey", catfile('keys', "$a.key"),
                                         "-peerkey", catfile('keys', "$a-peer.pub"),
                                         "-hexdump"],
                                        stdout => catfile($outdir, "derive-$a")));
            }
            foreach my $c (@ec_curves) {
                return 0 unless run(app(["openssl", "pkeyutl", "-derive",
                                         "-inkey", catfile('keys', "$c-a.key"),
                                         "-peerkey", catfile('keys', "$c-b.pub"),
                                         "-hexdump"],
                                        stdout => catfile($outdir, "derive-$c")))
                             && run(app(["openssl", "pkeyutl", "-verify",
                                         "-pubin",
                                         "-inkey", catfile('keys', "$c-a.pub"),
                                         "-rawin", "-digest", "sha256",
                                         "-in", catfile('data', '256'),
                                         "-sigfile", catfile('keys', "$c.sig")],
                                        stdout => catfile($outdir, "ecdsa-verify-$c")))
                             && run(app(["openssl", "pkeyutl", "-sign",
                                         "-inkey", catfile('keys', "$c-a.key"),
                                         "-rawin", "-digest", "sha256",
                                         "-in", catfile('data', '4096'),
                                         "-out", catfile($sigdir, "$c.sig")]));
            }
            return 1;
        };

        ok($sweep->('hw'), "CLI sweep accelerated");
        {
            local $ENV{$mask_var} = $mask_val;
            ok($sweep->('sw'), "CLI sweep software fallback");
        }

        opendir(my $dh, 'hw') or die "opendir hw: $!";
        my @files = sort grep { !/^\./ } readdir($dh);
        closedir($dh);

        my @diffs = grep {
            compare(catfile('hw', $_), catfile('sw', $_)) != 0
        } @files;
        is(join(', ', @diffs), '',
           "all " . scalar(@files) . " CLI sweep outputs match");

        foreach my $c (@ec_curves) {
            {
                local $ENV{$mask_var} = $mask_val;
                ok(run(app(["openssl", "pkeyutl", "-verify", "-pubin",
                            "-inkey", catfile('keys', "$c-a.pub"),
                            "-rawin", "-digest", "sha256",
                            "-in", catfile('data', '4096'),
                            "-sigfile", catfile('sig', 'hw', "$c.sig")])),
                   "ecdsa $c signed by hw verifies under sw");
            }
            ok(run(app(["openssl", "pkeyutl", "-verify", "-pubin",
                        "-inkey", catfile('keys', "$c-a.pub"),
                        "-rawin", "-digest", "sha256",
                        "-in", catfile('data', '4096'),
                        "-sigfile", catfile('sig', 'sw', "$c.sig")])),
               "ecdsa $c signed by sw verifies under hw");
        }
    };
}
