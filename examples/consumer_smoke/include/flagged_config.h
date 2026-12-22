#ifndef FLAGGED_CONFIG_H
#define FLAGGED_CONFIG_H

#include <stdint.h>

#if FLAGGED_LEVEL == 1
typedef uint32_t flagged_arg;
#else
typedef uint64_t flagged_arg;
#endif

#endif
