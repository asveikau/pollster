/*
 Copyright (C) 2020 Andrew Sveikauskas

 Permission to use, copy, modify, and distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
*/

//
// This is the deprecated interface on Darwin, for versions older than
// 10.15.
//

#include <pollster/ssl.h>

#include <common/c++/lock.h>
#include <common/c++/new.h>
#include <common/misc.h>

#include <sys/stat.h>
#include <unistd.h>

#include <string.h>
#include <utility>
#include <vector>

#include <Security/SecureTransport.h>

#include "macutils.h"

namespace {

struct SecureTransportFilter : public pollster::Filter
{
   SSLContextRef ssl;
   SSLProtocolSide side;
   pollster::SslArgs::CallbackStruct cb;
   std::vector<char> bufferedReads;
   const void *currentReadBuf;
   size_t currentReadBufLen;
   std::mutex writeLock;
   bool handshakeComplete;
   std::vector<std::pair<std::vector<char>, std::function<void(error*)>>> pendingWrites;

   struct WriteCallback : public std::enable_shared_from_this<WriteCallback>
   {
      std::function<void(error *err)> InnerCallback;
      std::mutex lock;
      int Count;

      WriteCallback() : Count(0) {}

      std::function<void(error *err)>
      Wrap()
      {
          ++Count;
          auto p = shared_from_this();
          return [p] (error *err) -> void { p->Call(err); };
      }

      void
      Call(error *err)
      {
         common::locker l;
         l.acquire(lock);
         if (!--Count)
            InnerCallback(err);
      }
   };
   std::shared_ptr<WriteCallback> currentWriteCb;

   SecureTransportFilter() :
     ssl(nullptr),
     side(kSSLClientSide),
     currentReadBuf(nullptr),
     currentReadBufLen(0),
     handshakeComplete(false)
   {
   }

   ~SecureTransportFilter()
   {
      if (ssl)
         CFRelease(ssl);
   }

   void
   Initialize(pollster::SslArgs &args, error *err)
   {
      OSStatus status = 0;

      pollster::ValidateSslArgs(args);

      cb = std::move(args.Callbacks);
      side = args.ServerMode ? kSSLServerSide : kSSLClientSide;

      struct stat statbuf;
      if (stat("/dev/random", &statbuf))
         ERROR_SET(err, unknown, "SecureTransport does not work without /dev/random");

      ssl = SSLCreateContext(nullptr, side, kSSLStreamType);
      if (!ssl)
         ERROR_SET(err, unknown, "Couldn't create SSL context");

      SSLSetConnection(ssl, this);
      SSLSetIOFuncs(
         ssl,
         // read
         [] (SSLConnectionRef connection, void *data, size_t *len) -> OSStatus
         {
            auto This = (SecureTransportFilter*)connection;
            size_t lenIn = *len;
            size_t lenOut = 0;
            size_t n = 0;

            auto &bufferedReads = This->bufferedReads;
            auto &currentReadBuf = This->currentReadBuf;
            auto &currentReadBufLen = This->currentReadBufLen;

            n = MIN(lenIn, bufferedReads.size());
            if (n)
            {
               memcpy(data, bufferedReads.data(), n);
               data = (char*)data+n;
               lenIn -= n;
               lenOut += n;
               bufferedReads.erase(bufferedReads.begin(), bufferedReads.begin()+n);
            }

            n = MIN(lenIn, currentReadBufLen);
            if (n)
            {
               memcpy(data, currentReadBuf, n);
               data = (char*)data+n;
               currentReadBuf = (const char*)currentReadBuf + n;
               lenIn -= n;
               currentReadBufLen -= n;
               lenOut += n;
            }

            *len = lenOut;
            if (lenIn)
               return errSSLWouldBlock;
            return 0;
         },
         // write
         [] (SSLConnectionRef connection, const void *data, size_t *len) -> OSStatus
         {
            auto This = (SecureTransportFilter*)connection;
            if (This->Events.get())
            {
               auto &currentWriteCb = This->currentWriteCb;
               This->Events->OnBytesToWrite(data, *len, currentWriteCb.get() ? currentWriteCb->Wrap(): std::function<void(error*)>());
               return 0;
            }
            *len = 0;
            return errSSLWouldBlock;
         }
      );

      if (args.Certificate.Get())
      {
         status = SSLSetCertificate(ssl, (CFArrayRef)args.Certificate->GetNativeObject());
         if (status)
            ERROR_SET(err, osstatus, status);
      }

      if (args.HostName)
      {
         status = SSLSetPeerDomainName(ssl, args.HostName, strlen(args.HostName));
         if (status)
            ERROR_SET(err, osstatus, status);
      }

   exit:;
   }

   void
   TryHandshake(error *err)
   {
      OSStatus status = 0;
      common::locker l;

      status = SSLHandshake(ssl);
      switch (status)
      {
      case 0:
         if (cb.OnCipherKnown)
         {
            SSLCipherSuite suite = 0;
            status = SSLGetNegotiatedCipher(ssl, &suite);
            if (status)
               ERROR_SET(err, osstatus, status);
            const char *name = GetCipherSuiteName(suite);
            if (!name)
               name = "Unrecognized";
            cb.OnCipherKnown(name, err);
            ERROR_CHECK(err);
         }
         ERROR_CHECK(err);
         l.acquire(writeLock);
         handshakeComplete = true;
         for (auto &p : pendingWrites)
            Write(p.first.data(), p.first.size(), p.second, false);
         pendingWrites.resize(0);
         pendingWrites.shrink_to_fit();
         l.release();
         break;
      case errSSLWouldBlock:
         break;
      default:
         ERROR_SET(err, osstatus, status);
      }
   exit:;
   }

   void
   Write(const void *buf, size_t len, const std::function<void(error*)> &onComplete)
   {
      Write(buf, len, onComplete, true);
   }

   void
   Write(const void *buf, size_t len, const std::function<void(error*)> &onComplete, bool locked)
   {
      std::shared_ptr<WriteCallback> writeCb;
      std::function<void(error*)> wrappedCb;
      common::locker l;
      error err;

      if (!len && !onComplete)
         return;

      if (onComplete)
      {
         try
         {
            writeCb = std::make_shared<WriteCallback>();
            writeCb->InnerCallback = onComplete;
         }
         catch (const std::bad_alloc&)
         {
            ERROR_SET(&err, nomem);
         }
      }

      if (locked)
         l.acquire(writeLock);

      if (!handshakeComplete)
      {
         if (!pendingWrites.size() && len == 0 && onComplete)
         {
            if (Events.get())
               Events->OnBytesToWrite(nullptr, 0, onComplete);
            return;
         }

         try
         {
            std::vector<char> tmp;
            tmp.insert(tmp.end(), (const char*)buf, (const char*)buf+len);
            pendingWrites.push_back(std::make_pair(std::move(tmp), onComplete));
            goto exit;
         }
         catch (const std::bad_alloc&)
         {
            ERROR_SET(&err, nomem);
         }
      }

      currentWriteCb = writeCb;
      if (writeCb.get())
         wrappedCb = writeCb->Wrap();

      while (len)
      {
         size_t out = 0;
         OSStatus status = SSLWrite(ssl, buf, len, &out);
         if (status)
            ERROR_SET(&err, osstatus, status);
         buf = (const char*)buf+out;
         len -= out;
      }

      currentWriteCb = std::shared_ptr<WriteCallback>();
      if (wrappedCb)
      {
         wrappedCb(&err);
         ERROR_CHECK(&err);
      }

   exit:
      if (ERROR_FAILED(&err) && Events.get())
      {
         Events->OnAsyncError(&err);
      }
   }

   void
   TryPlaintextRead(error *err)
   {
      char buf[4096];
      OSStatus status = 0;
      size_t out = 0;

      while (!(status = SSLRead(ssl, buf, sizeof(buf), &out)) && out)
      {
         Events->OnBytesReceived(buf, out, err);
         ERROR_CHECK(err);
         out = 0;
      }

      switch(status)
      {
      case 0:
      case errSSLWouldBlock:
         break;
      case errSSLClosedGraceful:
         if (Events.get())
         {
            Events->OnClosed(err);
            ERROR_CHECK(err);
         }
         break;
      default:
         ERROR_SET(err, osstatus, status);
      }

   exit:;
   }

   void
   OnBytesReceived(const void *buf, size_t len, error *err)
   {
      currentReadBuf = buf;
      currentReadBufLen = len;

      if (!handshakeComplete)
      {
         TryHandshake(err);
         ERROR_CHECK(err);
      }
      if (handshakeComplete)
      {
         TryPlaintextRead(err);
         ERROR_CHECK(err);
      }

      if (currentReadBufLen)
      {
         try
         {
            bufferedReads.insert(bufferedReads.end(), (char*)currentReadBuf, (char*)currentReadBuf+currentReadBufLen);
         }
         catch (const std::bad_alloc&)
         {
            ERROR_SET(err, nomem);
         }
      }
   exit:
      currentReadBuf = nullptr;
      currentReadBufLen = 0;
   }

   void
   OnEventsInitialized(error *err)
   {
      if (side == kSSLClientSide)
      {
         TryHandshake(err);
      }
   }
};

} // end namespace

void
pollster::CreateSslFilter(
   SslArgs &args,
   std::shared_ptr<pollster::Filter> &res,
   error *err
)
{
   SecureTransportFilter *f = nullptr;
   try
   {
      f = new SecureTransportFilter();
      res = std::shared_ptr<pollster::Filter>(f);
   }
   catch (const std::bad_alloc&)
   {
      ERROR_SET(err, nomem);
   }

   f->Initialize(args, err);
   ERROR_CHECK(err);

exit:
   if (ERROR_FAILED(err))
   {
      if (f && f != res.get())
         delete f;
      res = nullptr;
   }
}

void
pollster::InitSslLibrary(error *err)
{
}

