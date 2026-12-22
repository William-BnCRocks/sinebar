#ifndef FLAGGED_API_H
#define FLAGGED_API_H

#ifndef FLAGGED_CONFIG_H
#error "flagged_config.h must come from -include"
#endif
#ifdef FLAGGED_REMOVED
#error "FLAGGED_REMOVED must be undefined"
#endif

uint32_t flagged_level(flagged_arg value);

#endif
