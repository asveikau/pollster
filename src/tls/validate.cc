/*
 Copyright (C) 2026 Andrew Sveikauskas

 Permission to use, copy, modify, and distribute this software for any
 purpose with or without fee is hereby granted, provided that the above
 copyright notice and this permission notice appear in all copies.
*/

#include <pollster/socket.h>
#include <pollster/ssl.h>

bool
IsIp(const char *s)
{
   struct sockaddr_in in;
   struct sockaddr_in6 in6;

   if (inet_pton(AF_INET, s, &in.sin_addr) == 1)
      return true;

   if (inet_pton(AF_INET6, s, &in6.sin6_addr) == 1)
      return true;

   return false;
}

void
pollster::ValidateSslArgs(SslArgs &args)
{
   if (args.HostName && IsIp(args.HostName))
      args.HostName = nullptr;
}

