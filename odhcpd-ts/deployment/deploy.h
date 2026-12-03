/** @file
 * @brief Deployment group: artifact paths (decision D1)
 *
 * The shared build area, the pins, the source fetch and the patch live in
 * lib/tsapi_build.h. This header adds only the artifacts the deployment
 * group produces and checks.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __ODHCPD_DEPLOY_H__
#define __ODHCPD_DEPLOY_H__

#include "tsapi_build.h"

/* Artifacts the group checks (REQ-DEP-1): the compiled parse-unit object
 * and the consumer that links and drives the isolated inbound handler. */
#define DEPLOY_PARSE_OBJ    TSAPI_PARSE_OBJ
#define DEPLOY_CONSUMER     TSAPI_BUILD_OUT "/consumer"

#endif /* !__ODHCPD_DEPLOY_H__ */
