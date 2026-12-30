/*
 Copyright (C) 2020, 2026 Andrew Sveikauskas

 Permission to use, copy, modify, and distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
*/

//
// Common code used for both network.framework and SecureTransport
// backends
//

#include <pollster/ssl.h>
#include <common/c++/new.h>

#include <Foundation/Foundation.h>
#include <Security/Security.h>

namespace {

struct SecItemCert : public pollster::Certificate
{
   CFArrayRef ref;

   SecItemCert() : ref(nullptr) {}

   ~SecItemCert()
   {
      if (ref)
         CFRelease(ref);
   }

   void *
   GetNativeObject() { return (void*)ref; }
};

} // end namespace

static
CFStringRef
WrapStringLiteral(
   const char *str,
   error *err
)
{
   auto r = CFStringCreateWithBytesNoCopy(
      nullptr,
      (const UInt8*)str,
      strlen(str),
      kCFStringEncodingUTF8,
      false,
      kCFAllocatorNull
   );
   if (!r)
      error_set_nomem(err);
   return r;
}

static
CFDataRef
ReadIntoData(common::Stream *stream, error *err)
{
   char buf[4096];
   CFMutableDataRef data = nullptr;
   int64_t length = 0;

   length = stream->GetSize(err);
   ERROR_CHECK(err);
   length -= stream->GetPosition(err);
   ERROR_CHECK(err);

   if (length > LONG_MAX)
      ERROR_SET(err, unknown, "Length too long for CFData!");

   data = CFDataCreateMutable(nullptr, length);
   if (!data)
      ERROR_SET(err, nomem);

   for (;;)
   {
      auto r = stream->Read(buf, sizeof(buf), err);
      ERROR_CHECK(err);
      if (r <= 0)
         break;

      CFDataAppendBytes(data, (const UInt8*)buf, r);
   }
exit:
   if (ERROR_FAILED(err) && data)
   {
      CFRelease(data);
      data = nullptr;
   }
   return data;
}

extern "C" {
SecIdentityRef
SecIdentityCreate(
   CFAllocatorRef allocator,
   SecCertificateRef certificate,
   SecKeyRef privateKey
);
}

void
pollster::CreateCertificate(
   common::Stream *stream,
   Certificate **output,
   error *err
)
{
   common::Pointer<SecItemCert> r;
   OSStatus status = 0;
   CFDataRef data = nullptr;
   CFStringRef extension = nullptr;
   SecExternalFormat inputFormat = kSecFormatPEMSequence;
   SecExternalItemType itemType = kSecItemTypeAggregate;
   SecItemImportExportKeyParameters keyParams = {0};
   CFIndex nItems = 0;
   const void *firstItem = nullptr;
   CFTypeID typeId;
   SecIdentityRef identity = nullptr;

   common::New(r, err);
   ERROR_CHECK(err);

   data = ReadIntoData(stream, err);
   ERROR_CHECK(err);

   extension = WrapStringLiteral(".pem", err);
   ERROR_CHECK(err);

   status = SecItemImport(
      data,
      extension,
      &inputFormat,
      &itemType,
      0,
      &keyParams,
      nullptr,
      &r->ref
   );
   if (status)
      ERROR_SET(err, osstatus, status);

   nItems = CFArrayGetCount(r->ref);
   if (!nItems)
      ERROR_SET(err, unknown, "Empty list");

   firstItem = CFArrayGetValueAtIndex(r->ref, 0);
   typeId = CFGetTypeID(firstItem);
   if (typeId != SecIdentityGetTypeID())
   {
      SecKeyRef key = nullptr;
      std::vector<const void *> newArr;

      if (typeId != SecCertificateGetTypeID())
         ERROR_SET(err, unknown, "Expected certificate as first member");

      try
      {
         newArr.push_back(nullptr);
      }
      catch (const std::bad_alloc&)
      {
         ERROR_SET(err, nomem);
      }

      for (CFIndex i=1; i<nItems; ++i)
      {
         auto p = CFArrayGetValueAtIndex(r->ref, i);
         if (CFGetTypeID(p) == SecKeyGetTypeID())
         {
            if (key)
               ERROR_SET(err, unknown, "Unexpected: multiple private keys");
            key = (SecKeyRef)p;
            continue;
         }

         try
         {
            newArr.push_back(p);
         }
         catch (const std::bad_alloc&)
         {
            ERROR_SET(err, nomem);
         }
      }

      if (!key)
         ERROR_SET(err, unknown, "Cannot find key");

      identity = SecIdentityCreate(
         nullptr,
         (SecCertificateRef)firstItem,
         key
      );
      if (!identity)
         ERROR_SET(err, unknown, "Cannot create identity");
      newArr[0] = identity;

      auto newCfArr = CFArrayCreate(
         nullptr,
         newArr.data(),
         newArr.size(),
         &kCFTypeArrayCallBacks
      );
      if (!newCfArr)
         ERROR_SET(err, nomem);

      CFRelease(r->ref);
      r->ref = newCfArr;
   }

exit:
   if (data)
      CFRelease(data);
   if (extension)
      CFRelease(extension);
   if (identity)
      CFRelease(identity);
   if (ERROR_FAILED(err))
      r = nullptr;
   *output = r.Detach();
}

#include <Availability.h>

namespace pollster { namespace mac {

const char *
GetCipherSuiteName(SSLCipherSuite suite)
{
   switch (suite)
   {
#define MAP(X) case X: return #X;
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 150000
   MAP(TLS_AES_128_GCM_SHA256);
   MAP(TLS_AES_256_GCM_SHA384);
   MAP(TLS_CHACHA20_POLY1305_SHA256);
#endif
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 130000
   MAP(TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
#endif
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 120000
   MAP(TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
#else
#endif
   MAP(SSL_RSA_EXPORT_WITH_RC4_40_MD5);
   MAP(SSL_RSA_EXPORT_WITH_RC2_CBC_40_MD5);
   MAP(SSL_RSA_WITH_IDEA_CBC_SHA);
   MAP(SSL_RSA_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_RSA_WITH_DES_CBC_SHA);
   MAP(SSL_DH_DSS_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_DH_DSS_WITH_DES_CBC_SHA);
   MAP(SSL_DH_RSA_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_DH_RSA_WITH_DES_CBC_SHA);
   MAP(SSL_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_DHE_DSS_WITH_DES_CBC_SHA);
   MAP(SSL_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_DHE_RSA_WITH_DES_CBC_SHA);
   MAP(SSL_DH_anon_EXPORT_WITH_RC4_40_MD5);
   MAP(SSL_DH_anon_EXPORT_WITH_DES40_CBC_SHA);
   MAP(SSL_DH_anon_WITH_DES_CBC_SHA);
   MAP(SSL_FORTEZZA_DMS_WITH_NULL_SHA);
   MAP(SSL_FORTEZZA_DMS_WITH_FORTEZZA_CBC_SHA);
   MAP(TLS_RSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_DH_DSS_WITH_AES_128_CBC_SHA);
   MAP(TLS_DH_RSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_DHE_DSS_WITH_AES_128_CBC_SHA);
   MAP(TLS_DHE_RSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_DH_anon_WITH_AES_128_CBC_SHA);
   MAP(TLS_RSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_DH_DSS_WITH_AES_256_CBC_SHA);
   MAP(TLS_DH_RSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_DHE_DSS_WITH_AES_256_CBC_SHA);
   MAP(TLS_DHE_RSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_DH_anon_WITH_AES_256_CBC_SHA);
   MAP(TLS_ECDH_ECDSA_WITH_NULL_SHA);
   MAP(TLS_ECDH_ECDSA_WITH_RC4_128_SHA);
   MAP(TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_ECDHE_ECDSA_WITH_NULL_SHA);
   MAP(TLS_ECDHE_ECDSA_WITH_RC4_128_SHA);
   MAP(TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_ECDH_RSA_WITH_NULL_SHA);
   MAP(TLS_ECDH_RSA_WITH_RC4_128_SHA);
   MAP(TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_ECDH_RSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_ECDH_RSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_ECDHE_RSA_WITH_NULL_SHA);
   MAP(TLS_ECDHE_RSA_WITH_RC4_128_SHA);
   MAP(TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA);
   MAP(TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA);
   MAP(TLS_ECDH_anon_WITH_NULL_SHA);
   MAP(TLS_ECDH_anon_WITH_RC4_128_SHA);
   MAP(TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_ECDH_anon_WITH_AES_128_CBC_SHA);
   MAP(TLS_ECDH_anon_WITH_AES_256_CBC_SHA);
   MAP(TLS_NULL_WITH_NULL_NULL);
   MAP(TLS_RSA_WITH_NULL_MD5);
   MAP(TLS_RSA_WITH_NULL_SHA);
   MAP(TLS_RSA_WITH_RC4_128_MD5);
   MAP(TLS_RSA_WITH_RC4_128_SHA);
   MAP(TLS_RSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_RSA_WITH_NULL_SHA256);
   MAP(TLS_RSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_RSA_WITH_AES_256_CBC_SHA256);
   MAP(TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DH_DSS_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DH_RSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DHE_DSS_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DHE_RSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DH_DSS_WITH_AES_256_CBC_SHA256);
   MAP(TLS_DH_RSA_WITH_AES_256_CBC_SHA256);
   MAP(TLS_DHE_DSS_WITH_AES_256_CBC_SHA256);
   MAP(TLS_DHE_RSA_WITH_AES_256_CBC_SHA256);
   MAP(TLS_DH_anon_WITH_RC4_128_MD5);
   MAP(TLS_DH_anon_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DH_anon_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DH_anon_WITH_AES_256_CBC_SHA256);
   MAP(TLS_PSK_WITH_RC4_128_SHA);
   MAP(TLS_PSK_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_PSK_WITH_AES_128_CBC_SHA);
   MAP(TLS_PSK_WITH_AES_256_CBC_SHA);
   MAP(TLS_DHE_PSK_WITH_RC4_128_SHA);
   MAP(TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_DHE_PSK_WITH_AES_128_CBC_SHA);
   MAP(TLS_DHE_PSK_WITH_AES_256_CBC_SHA);
   MAP(TLS_RSA_PSK_WITH_RC4_128_SHA);
   MAP(TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA);
   MAP(TLS_RSA_PSK_WITH_AES_128_CBC_SHA);
   MAP(TLS_RSA_PSK_WITH_AES_256_CBC_SHA);
   MAP(TLS_PSK_WITH_NULL_SHA);
   MAP(TLS_DHE_PSK_WITH_NULL_SHA);
   MAP(TLS_RSA_PSK_WITH_NULL_SHA);
   MAP(TLS_RSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_RSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DHE_RSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DHE_RSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DH_RSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DH_RSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DHE_DSS_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DHE_DSS_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DH_DSS_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DH_DSS_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DH_anon_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DH_anon_WITH_AES_256_GCM_SHA384);
   MAP(TLS_PSK_WITH_AES_128_GCM_SHA256);
   MAP(TLS_PSK_WITH_AES_256_GCM_SHA384);
   MAP(TLS_DHE_PSK_WITH_AES_128_GCM_SHA256);
   MAP(TLS_DHE_PSK_WITH_AES_256_GCM_SHA384);
   MAP(TLS_RSA_PSK_WITH_AES_128_GCM_SHA256);
   MAP(TLS_RSA_PSK_WITH_AES_256_GCM_SHA384);
   MAP(TLS_PSK_WITH_AES_128_CBC_SHA256);
   MAP(TLS_PSK_WITH_AES_256_CBC_SHA384);
   MAP(TLS_PSK_WITH_NULL_SHA256);
   MAP(TLS_PSK_WITH_NULL_SHA384);
   MAP(TLS_DHE_PSK_WITH_AES_128_CBC_SHA256);
   MAP(TLS_DHE_PSK_WITH_AES_256_CBC_SHA384);
   MAP(TLS_DHE_PSK_WITH_NULL_SHA256);
   MAP(TLS_DHE_PSK_WITH_NULL_SHA384);
   MAP(TLS_RSA_PSK_WITH_AES_128_CBC_SHA256);
   MAP(TLS_RSA_PSK_WITH_AES_256_CBC_SHA384);
   MAP(TLS_RSA_PSK_WITH_NULL_SHA256);
   MAP(TLS_RSA_PSK_WITH_NULL_SHA384);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384);
   MAP(TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384);
   MAP(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384);
   MAP(TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256);
   MAP(TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256);
   MAP(TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384);
   MAP(TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
   MAP(SSL_RSA_WITH_RC2_CBC_MD5);
   MAP(SSL_RSA_WITH_IDEA_CBC_MD5);
   MAP(SSL_RSA_WITH_DES_CBC_MD5);
   MAP(SSL_RSA_WITH_3DES_EDE_CBC_MD5);
   MAP(SSL_NO_SUCH_CIPHERSUITE);
#undef MAP
   }
   return nullptr;
}

} } // end namepsace
