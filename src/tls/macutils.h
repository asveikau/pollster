/*
 Copyright (C) 2020, 2026 Andrew Sveikauskas

 Permission to use, copy, modify, and distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
*/

#ifndef tls_macutils_h_
#define tls_macutils_h_ 1

#include <Security/Security.h>

namespace pollster { namespace mac {

const char *
GetCipherSuiteName(SSLCipherSuite suite);

} } // end namespace

using pollster::mac::GetCipherSuiteName;

#endif