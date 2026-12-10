#ifndef CONSUMER_SMOKE_DEMO_C_API_H
#define CONSUMER_SMOKE_DEMO_C_API_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t consumer_smoke_add(uint32_t a, uint32_t b);
uint32_t consumer_smoke_tls_bump(uint32_t delta);

#ifdef __cplusplus
}
#endif

#endif
