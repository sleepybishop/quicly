#ifndef quicly_flexicast_internal_h
#define quicly_flexicast_internal_h

#include "quicly/flexicast.h"

/* cipher suite change replaces the receiver flow within the same membership */
void quicly_flexicast_copy_received_ecn(quicly_flexicast_flow_t *dst, const quicly_flexicast_flow_t *src);

#endif
