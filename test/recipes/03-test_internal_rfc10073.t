#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use OpenSSL::Test;

use OpenSSL::Test qw/:DEFAULT data_file/;
use OpenSSL::Test::Utils;

setup("test_internal_rfc10073");
plan skip_all => 'ML-DSA is disabled' if disabled('ml-dsa');
plan tests => 1;

ok(run(test(["rfc10073_test", map { data_file("profile-$_.pem") }
    (39, 40, 41, 45, 48, 49)])));
