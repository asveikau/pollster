/*
 Copyright (C) 2026 Andrew Sveikauskas

 Permission to use, copy, modify, and distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
*/

//
// Hacky support for network.framework on Darwin.
//
// This sets up a dummy UDP socket and redirects it to I/O callbacks
// instead of relying on the framework for I/O.
//
// Much credit, inspiration, and credit for a few lifted snippets goes
// to pal_networkframework.m from the .NET project, which appears with
// the notice:
//    Licensed to the .NET Foundation under one or more agreements.
//    The .NET Foundation licenses this file to you under the MIT license.
// Github authors for that file's first commit:
//    Radek Zikmund, Ahmet İbrahim Aksoy, Stephen Toub, Adeel Mujahid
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

#include <Foundation/Foundation.h>
#include <Network/Network.h>
#include <Security/Security.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "macutils.h"

namespace { struct NwFrameworkFilter; }

@interface NwFrameworkFilterContextHolder : NSObject
{
@public
   std::weak_ptr<NwFrameworkFilter> context;
}
@end
@implementation NwFrameworkFilterContextHolder
@end

namespace {

static void
error_set_nw(error *err, nw_error_t nw_error);

struct NwFrameworkFilter : public pollster::Filter, public std::enable_shared_from_this<NwFrameworkFilter>
{
   dispatch_queue_t queue;
   nw_connection_t conn;
   nw_framer_t framer;
   bool handshakeAttempted, handshakeComplete;
   bool serverMode;
   pollster::SslArgs::CallbackStruct cb;
   dispatch_semaphore_t framerSem;

   NwFrameworkFilter() :
      conn(nullptr),
      framer(nullptr),
      handshakeAttempted(false),
      handshakeComplete(false),
      serverMode(false)
   {
      queue = dispatch_queue_create("pollster.queue", NULL);
      framerSem = dispatch_semaphore_create(0);
   }

   ~NwFrameworkFilter()
   {
      if (framerSem)
         dispatch_release(framerSem);
      if (framer)
         nw_release(framer);
      if (conn)
      {
         nw_connection_cancel(conn);
         nw_release(conn);
      }
      if (queue)
         dispatch_release(queue);
   }

   static
   std::shared_ptr<NwFrameworkFilter>
   FramerGetContext(nw_framer_t framer)
   {
      nw_protocol_options_t framer_options = nw_framer_copy_options(framer);
      auto r = FramerGetContext(framer_options);
      nw_release(framer_options);
      return r;
   }

   static
   std::shared_ptr<NwFrameworkFilter>
   FramerGetContext(nw_protocol_options_t framer_options)
   {
      NwFrameworkFilterContextHolder *obj = nw_framer_options_copy_object_value(framer_options, "GCHANDLE");
      auto r = obj->context.lock();
      [obj release];
      return r;
   }

   void
   Initialize(pollster::SslArgs &args, error *err)
   {
      pollster::ValidateSslArgs(args);

      cb = std::move(args.Callbacks);
      serverMode = args.ServerMode;

      static nw_protocol_definition_t framer_definition;
      if (!framer_definition)
      {
         static nw_framer_output_handler_t framer_output_handler = Block_copy(^(nw_framer_t framer, nw_framer_message_t message, size_t message_length, bool is_complete)
         {
            // This is called to write ciphertext
            //
            auto context = FramerGetContext(framer);
            if (context.get())
               context->OnFramer(framer);

            nw_framer_parse_output(framer, 1, message_length, NULL, ^size_t(uint8_t *buffer, size_t buffer_length, bool is_complete2)
            {
               auto context = FramerGetContext(framer);
               if (context.get())
                  context->OnBytesToWrite(buffer, buffer_length);
               (void)is_complete2;
               (void)message;
               return buffer_length;
            });

            (void)is_complete;
         });

         static nw_framer_stop_handler_t framer_stop_handler = Block_copy(^bool(nw_framer_t framer)
         {
            (void)framer;
            return TRUE;
         });

         static nw_framer_start_handler_t framer_start = ^nw_framer_start_result_t(nw_framer_t framer)
         {
            auto context = FramerGetContext(framer);

            if (context.get())
               context->OnFramer(framer);

            nw_framer_set_output_handler(framer, framer_output_handler);
            nw_framer_set_stop_handler(framer, framer_stop_handler);

            return nw_framer_start_result_ready;
         };

         framer_definition = nw_framer_create_definition(
            "pollster.tlsframer",
            NW_FRAMER_CREATE_FLAGS_DEFAULT,
            framer_start
         );
      }

      nw_protocol_options_t tls = nw_tls_create_options();
      sec_protocol_options_t sec = nw_tls_copy_sec_protocol_options(tls);

      if (args.HostName)
         sec_protocol_options_set_tls_server_name(sec, args.HostName);
      else if (!serverMode)
      {
         sec_protocol_options_set_verify_block(
            sec,
            ^(sec_protocol_metadata_t md, sec_trust_t t, sec_protocol_verify_complete_t complete)
            {
               SecTrustRef trust = sec_trust_copy_ref(t);
               SecPolicyRef policy = SecPolicyCreateSSL(!serverMode, nullptr);
               CFErrorRef cferr = NULL;
               bool ok = false;

               if (SecTrustSetPolicies(trust, policy) == errSecSuccess)
                  ok = SecTrustEvaluateWithError(trust, &cferr);

               CFRelease(policy);
               CFRelease(trust);
               complete(ok);
            },
            queue
         );
      }

      if (args.Certificate.Get())
      {
         auto arrayRef = (CFArrayRef)args.Certificate->GetNativeObject();
         auto secIdRef = (SecIdentityRef)CFArrayGetValueAtIndex(arrayRef, 0);

         auto certs =
             CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);

         for (int i=1; i<CFArrayGetCount(arrayRef); i++)
         {
            auto item = CFArrayGetValueAtIndex(arrayRef, i);
            CFArrayAppendValue(certs, item);
         }

         auto sec_id = sec_identity_create_with_certificates(secIdRef, certs);
         CFRelease(certs);
         sec_protocol_options_set_local_identity(sec, sec_id);
         sec_release(sec_id);
      }

      nw_parameters_t p = nw_parameters_create_secure_udp(
          NW_PARAMETERS_DISABLE_PROTOCOL,
          NW_PARAMETERS_DEFAULT_CONFIGURATION
      );

      nw_protocol_stack_t st = nw_parameters_copy_default_protocol_stack(p);

      nw_protocol_options_t framer_options = nw_framer_create_options(framer_definition);
      auto wrapper = [NwFrameworkFilterContextHolder new];
      wrapper->context = shared_from_this();
      nw_framer_options_set_object_value(
         framer_options,
         "GCHANDLE", wrapper
      );
      [wrapper release];
      nw_protocol_stack_prepend_application_protocol(st, framer_options);

      nw_protocol_stack_prepend_application_protocol(st, tls);

      nw_listener_t listener = nullptr;
      dispatch_semaphore_t inboundSem = nullptr;
      dispatch_semaphore_t listenerReadySem = nullptr;
      int fd = -1;

      if (serverMode)
      {
         // This is a crazy hack.
         // Sever mode needs a UDP socket to initiate state.  We'll open one, won't
         // care about the port, then we send a packet to it to wake up, then tear it
         // down.
         //
         nw_endpoint_t localEndpoint = nw_endpoint_create_host("127.0.0.1", "0");
         nw_parameters_set_local_endpoint(p, localEndpoint);
         nw_release(localEndpoint);

         listener = nw_listener_create(p);
         if (!listener)
            ERROR_SET(err, unknown, "Failed to create listener");

         __block nw_connection_t inbound = NULL;

         inboundSem = dispatch_semaphore_create(0);
         listenerReadySem = dispatch_semaphore_create(0);

         nw_listener_set_queue(listener, queue);

         nw_listener_set_state_changed_handler(listener, ^(nw_listener_state_t state, nw_error_t nw_error)
         {
            if (nw_error)
               ERROR_SET(err, nw, nw_error);

            if (state == nw_listener_state_ready)
            {
               dispatch_semaphore_signal(listenerReadySem);
            }
            else if (state == nw_listener_state_failed)
            {
               ERROR_SET(err, unknown, "Listener failed");
            }
         exit:
            if (ERROR_FAILED(err))
            {
               dispatch_semaphore_signal(listenerReadySem);
               dispatch_semaphore_signal(inboundSem);
            }
         });
         nw_listener_set_new_connection_handler(listener, ^(nw_connection_t newConn)
         {
            if (!inbound)
            {
               inbound = newConn;
               nw_connection_set_queue(inbound, queue);
               nw_retain(inbound);
               dispatch_semaphore_signal(inboundSem);
            }
         });

         nw_listener_start(listener);
         dispatch_semaphore_wait(listenerReadySem, DISPATCH_TIME_FOREVER);
         ERROR_CHECK(err);

         fd = socket(PF_INET, SOCK_DGRAM, 0);
         if (fd < 0)
            ERROR_SET(err, errno, errno);
         struct sockaddr_in sin = {0};
         inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
         sin.sin_port = htons(nw_listener_get_port(listener));

         for (;;)
         {
            auto r = sendto(fd, "", 1, 0, (struct sockaddr*)&sin, sizeof(sin));
            if (r < 0 && (errno == EINTR))
               continue;
            if (r < 0)
               ERROR_SET(err, errno, errno);
            if (r != 1)
               ERROR_SET(err, unknown, "Unexpected result");
            break;
         }

         dispatch_semaphore_wait(inboundSem, DISPATCH_TIME_FOREVER);
         ERROR_CHECK(err);

         conn = inbound;

         nw_listener_cancel(listener);
         nw_release(listener);
         listener = nullptr;
      }
      else
      {
         conn = nw_connection_create(
            nw_endpoint_create_host("127.0.0.1", "137"),
            p
         );

         nw_connection_set_queue(conn, queue);
      }

#if 0
      if (args.Server) ...
      if (args.Certificate.Get())
      {
         status = SSLSetCertificate(ssl, (CFArrayRef)args.Certificate->GetNativeObject());
         if (status)
            ERROR_SET(err, osstatus, status);
      }
#endif

   exit:
      if (listener)
         nw_listener_cancel(listener);
      void *objs[] = {framer_options, st, p, sec, tls, listener};
      for (auto obj : objs)
      {
         if (obj)
            nw_release(obj);
      }
      dispatch_object_t sems[] = {listenerReadySem, inboundSem};
      for (auto sem : sems)
      {
         if (sem)
            dispatch_release(sem);
      }
      if (fd >= 0)
         close(fd);
   }

   void
   OnFramer(nw_framer_t framer)
   {
      if (!this->framer)
      {
         this->framer = framer;
         nw_retain(framer);

         dispatch_semaphore_signal(framerSem);
      }
   }

   void
   TryHandshake(error *err)
   {
      if (handshakeAttempted)
         return;
      handshakeAttempted = true;

      auto ev = Events;

      nw_connection_set_state_changed_handler(conn, ^(nw_connection_state_t status, nw_error_t nw_error)
      {
         error err;

         if (nw_error)
            ERROR_SET(&err, nw, nw_error);

         switch (status)
         {
         case nw_connection_state_failed:
         case nw_connection_state_invalid:
            ERROR_SET(&err, unknown, "Network framework error");
            break;
         case nw_connection_state_ready:
            handshakeComplete = true;

            if (cb.OnCipherKnown)
            {
               auto tls = nw_protocol_copy_tls_definition();
               auto meta = nw_connection_copy_protocol_metadata(conn, tls);
               auto secMeta = nw_tls_copy_sec_protocol_metadata(meta);
               auto suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(secMeta);
               auto name = GetCipherSuiteName(suite);

               for (auto obj : {(void*)secMeta, (void*)meta, (void*)tls})
               {
                  if (obj)
                     nw_release(obj);
               }

               if (!name)
                  name = "Unrecognized";
               cb.OnCipherKnown(name, &err);
               ERROR_CHECK(&err);
            }
         }

      exit:
         if (ERROR_FAILED(&err) && ev.get())
            ev->OnAsyncError(&err);
      });

      nw_connection_start(conn);

      if (!framer)
         dispatch_semaphore_wait(framerSem, DISPATCH_TIME_FOREVER);
   exit:;
   }

   std::vector<std::function<void(error*)>> writeCallbacks;

   void
   Write(const void *buf, size_t len, const std::function<void(error*)> &onComplete)
   {
      error err;
      error *errp = &err;
      dispatch_data_t data = nullptr;

      data = dispatch_data_create(buf, len, queue, ^{});

      TryHandshake(&err);
      ERROR_CHECK(&err);

      dispatch_async(
         queue,
         ^{
            try
            {
               writeCallbacks.push_back(std::move(onComplete));
            }
            catch (const std::bad_alloc&)
            {
               error_set_nomem(errp);
            }
         }
      );

      nw_connection_send(conn, data, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, FALSE, ^(nw_error_t nw_error)
      {
         // previous enqueued item failed?
         ERROR_CHECK(errp);

         if (nw_error)
            ERROR_SET(errp, nw, nw_error);
      exit:;
      });

      // Wait for above to finish.
      //
      dispatch_sync(queue, ^{});
      ERROR_CHECK(&err);

   exit:
      if (ERROR_FAILED(&err) && Events.get())
         Events->OnAsyncError(&err);
      if (data)
         dispatch_release(data);
   }

   void
   OnBytesToWrite(const void *buf, size_t len)
   {
      std::function<void(error*)> cb;
      if (handshakeComplete && writeCallbacks.size())
      {
         cb = std::move(writeCallbacks[writeCallbacks.size()-1]);
         writeCallbacks.resize(writeCallbacks.size()-1);
      }
      if (Events.get())
         Events->OnBytesToWrite(buf, len, cb);
   }

   void
   TryPlaintextRead(error *err)
   {
      size_t length = 4096;

      auto ev = Events;

      nw_connection_receive(conn, 0, length, ^(dispatch_data_t content, nw_content_context_t ctx, bool is_complete, nw_error_t nw_error)
      {
         error err;

         if (content)
         {
            const void *buffer;
            size_t bufferLength;
            dispatch_data_t tmp = dispatch_data_create_map(content, &buffer, &bufferLength);
            ev->OnBytesReceived(buffer, bufferLength, &err);
            dispatch_release(tmp);
            ERROR_CHECK(&err);
         }

         if (nw_content_context_get_is_final(ctx))
         {
            ev->OnClosed(&err);
            ERROR_CHECK(&err);
         }

         if (nw_error)
            ERROR_SET(&err, nw, nw_error);

      exit:
         if (ERROR_FAILED(&err) && ev.get())
            ev->OnAsyncError(&err);
      });
   exit:;
   }

   void
   OnBytesReceived(const void *buf, size_t len, error *err)
   {
      nw_framer_message_t message = nullptr;
      dispatch_semaphore_t sem = nullptr;

      TryHandshake(err);
      ERROR_CHECK(err);

      message = nw_framer_message_create(framer);

      if (!message)
      {
         ERROR_SET(err, unknown, "Failed to create message");
      }

      sem = dispatch_semaphore_create(0);

      nw_framer_async(framer, ^(void)
      {
         nw_framer_deliver_input(framer, (const unsigned char*)buf, len, message, len ? FALSE : TRUE);
         nw_release(message);

         TryPlaintextRead(err);
         ERROR_CHECK(err);

      exit:
         dispatch_semaphore_signal(sem);
      });

      dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
      ERROR_CHECK(err);
   exit:
      if (sem)
         dispatch_release(sem);
   }

   void
   OnEventsInitialized(error *err)
   {
      if (!serverMode)
         TryHandshake(err);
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
   NwFrameworkFilter *f = nullptr;
   try
   {
      f = new NwFrameworkFilter();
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

namespace {

static void
error_set_nw(error *err, nw_error_t nw_error)
{
   auto domain = nw_error_get_error_domain(nw_error);
   auto code = nw_error_get_error_code(nw_error);

   switch (domain)
   {
   case nw_error_domain_posix:
      error_set_errno(err, code);
      return;
   default:
   }

   err->source = (error_source)(('n' << 24) | ('w' << 16) | domain);
   err->code = code;
   err->context = nullptr;
   err->free_fn = nullptr;

   CFErrorRef cfError = nw_error_copy_cf_error(nw_error);
   if (cfError)
   {
      CFStringRef desc = CFErrorCopyDescription(cfError);
      if (desc)
      {
         auto msg = CFStringGetCStringPtr(desc, kCFStringEncodingUTF8);
         if (msg)
            err->context = strdup(msg);
         CFRelease(desc);
      }
      CFRelease(cfError);
   }
   err->get_string = [] (error *err) -> const char *
   {
      if (err->context)
         return (const char*)err->context;
      return "Network framework error";
   };
   if (err->context)
      err->free_fn = free;
}

} // end namespace

