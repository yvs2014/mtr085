#ifndef RAW_H
#define RAW_H

#include <netcommon.h>

#define RECVSOCK recvsock
#define SENDSOCK sendsock
extern int recvsock;
extern int sendsock;

int icmph_seq(const _icmphdr *icmp) NONNULL(1);

#endif
