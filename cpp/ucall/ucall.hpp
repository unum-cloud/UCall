/**
 *  @file cpp/ucall/ucall.hpp
 *  @author Ash Vardanian
 *  @date November 18, 2026
 *  @brief The UCall C++ interface behind one include: the shared vocabulary, the servers, the
 *      clients and the Raft groups.
 */
#pragma once
#if defined(UCALL_HEADER_ONLY) && UCALL_HEADER_ONLY
#error "The UCall C++ SDK links the library; link ucall::cpp, not ucall::header"
#endif

#include "ucall/client.hpp" // `client_t`, `response_t`, `completed_t`
#include "ucall/raft.hpp"   // `raft_group_t`, `raft_security_t`, `raft_entry_t`
#include "ucall/server.hpp" // `server_t`, `request_t`, `reply_stream_t`, `batch_t`, `pooled_batch_endpoint_t`
#include "ucall/types.hpp"  // `status_t`, `expected`, `deferred`, `awaiter`
