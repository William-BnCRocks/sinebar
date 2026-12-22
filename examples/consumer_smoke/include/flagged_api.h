#ifndef FLAGGED_API_H
#define FLAGGED_API_H

#ifndef FLAGGED_CONFIG_H
#error "flagged_config.h must come from -include"
#endif
#if FLAGGED_FROM_MACRO_FILE != 1
#error "flagged_macros.h must come from -imacros"
#endif
#if FLAGGED_ORDER != 1
#error "flagged_order.h must come from the working directory"
#endif
#ifdef FLAGGED_REMOVED
#error "FLAGGED_REMOVED must be undefined"
#endif

uint32_t flagged_level(flagged_arg value);

#endif
