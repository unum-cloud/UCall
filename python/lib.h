/**
 *  @file python/lib.h
 *  @author Ash Vardanian
 *  @date January 30, 2023
 *  @brief Declarations shared by every UCall CPython translation unit.
 *
 *  One extension, one file per header of the C interface: @c types.c owns statuses, enums, the
 *  error type and Noise keys, @c server.c owns interfaces, servers, requests and batch endpoints,
 *  @c client.c owns clients, completions and responses, @c json.c converts JSON values, and
 *  @c lib.c owns the argument parsing, enum mirrors and error mapping every file shares, with the
 *  module glue. A Python object's structure takes its class name, @c Server for @c ucall.Server,
 *  its spec @c ServerSpec, and its heap type @c ServerType, made from the spec at module init so
 *  the extension builds against the stable ABI. A helper shared through this header takes the
 *  @c ucall_py_ prefix, and one a file keeps to itself takes none.
 *
 *  @section python_polling Polling Owners
 *
 *  UCall creates no threads, and neither does this module. Application threads call the polling
 *  verbs, @c Server.take_call, @c take_calls, @c run, @c take_pooled_batch and
 *  @c take_pooled_batches, and @c Client.take_completed with the blocking calls built on it, each
 *  dropping the interpreter lock for the length of the C call. Endpoint callbacks, batch
 *  callbacks and peer authorizers take it back with @c PyGILState_Ensure on whichever thread is
 *  polling. An exception escaping a handler goes to @c sys.unraisablehook, and every request it
 *  left unanswered gets a 500, so one faulty handler never stops a loop. A call that blocks for
 *  the application, @c run and the blocking client calls, waits in slices of
 *  @c ucall_py_interrupt_period_microseconds_k, checking for signals between them for Ctrl+C.
 *
 *  @section python_handlers Typed Handlers
 *
 *  Registering a handler resolves its signature once, through @c inspect.signature and
 *  @c typing.get_type_hints, into a table of parameters kept in the endpoint's context. A handler
 *  taking two parameters, the second annotated @c Request, receives the server and the request, as
 *  the C callback does. Any other handler is called with keyword arguments bound per request in C:
 *  a path placeholder, then the query, percent-decoded, then a JSON object body parsed once, then
 *  the default. A value that does not convert, or a missing one, answers 400 without calling the
 *  handler, and no request object is ever made for such a handler. Return values become replies in
 *  C too: bytes-like objects as binary, @c str as UTF-8 text, None from a typed handler as 204, and
 *  everything else as JSON.
 *
 *  @section python_requests Request Lifetime
 *
 *  A @c Request is a plain handle: the C request and the identity of the server that received it.
 *  Every read and reply is a @c Server verb named after its C verb, which compares the identities
 *  before touching the handle, so a request kept past its server, or passed to another one,
 *  raises @c invalid_argument rather than reading freed memory. Dropping a request does nothing:
 *  its event loop answers it 504 once the server's reply deadline passed, and the stop answers
 *  every one still held.
 *
 *  @c Server.request_body, @c request_parts and @c request_body_chunks view the received bytes
 *  without a copy, each view counted among its request's exports and holding the server, and a
 *  reply is refused while any is alive, as a @c bytearray refuses to resize, because the reply
 *  frees the bytes under it. The one view a reply accepts is the request's own body passed as the
 *  reply body, which the reply releases before answering. A @c Deferred keeps its outcome on the
 *  heap with the @c Memory and @c File parts the loop reads; @c reply_begin moves the request into
 *  a @c ReplyStream, a @c Deferred holding that request, into whose parts list every later
 *  @c reply_append adds its own, so the loop never reads freed memory, as the library makes that
 *  outcome final on a cut, the reply deadline or a stop.
 *
 *  @section python_clients Client Calls
 *
 *  Every accepted call is a @c Completed object whose address is the C cookie. It holds the URL,
 *  headers, body and key the client reads until retrieval, and links into its client's in-flight
 *  list so a client freed with calls outstanding can release them after @c ucall_client_free
 *  returns. A blocking call takes its own @c Completed by that cookie, leaving every other one
 *  queued in the library for the next @c take_completed.
 *
 *  @section python_calling_convention Arguments Parsing
 *
 *  No PyBind11, NanoBind or SWIG, only the CPython API, and never @c PyArg_ParseTupleAndKeywords,
 *  whose format specifiers are parsed at runtime and which cannot use the fast calling convention.
 *  Every verb taking more than one argument is @c METH_FASTCALL | @c METH_KEYWORDS and binds its
 *  arguments through one table of names, @c ucall_py_parse_fast.
 */
#ifndef UNUM_UCALL_PYTHON_LIB_H
#define UNUM_UCALL_PYTHON_LIB_H

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stddef.h> // `size_t`, `offsetof`
#include <string.h> // `memcpy`, `memset`, `strlen`

#include <yyjson.h> // `yyjson_val`

#include "ucall/ucall.h"

#pragma region Free Threading

/** Serializes threads on one object where no interpreter lock does; the lock does it otherwise. */
typedef struct ucall_py_section_t {
#ifdef Py_GIL_DISABLED
    PyCriticalSection critical;
#else
    char unused;
#endif
} ucall_py_section_t;

static inline void ucall_py_section_begin([[maybe_unused]] ucall_py_section_t* section,
                                          [[maybe_unused]] PyObject* object) {
#ifdef Py_GIL_DISABLED
    PyCriticalSection_Begin(&section->critical, object);
#endif
}

static inline void ucall_py_section_end([[maybe_unused]] ucall_py_section_t* section) {
#ifdef Py_GIL_DISABLED
    PyCriticalSection_End(&section->critical);
#endif
}

/** Tells a free-threaded interpreter that @p module runs without its lock; a no-op otherwise. */
static inline int ucall_py_module_without_lock([[maybe_unused]] PyObject* module) {
#ifdef Py_GIL_DISABLED
    return PyUnstable_Module_SetGIL(module, Py_MOD_GIL_NOT_USED);
#else
    return 0;
#endif
}

#pragma endregion Free Threading

#pragma region Arguments

/** Compile-time constants of the binding layer. */
enum {

    /** Fast-call plus keywords, the calling convention of every verb with several arguments. */
    ucall_py_method_flags_k = METH_FASTCALL | METH_KEYWORDS,

    /** The longest a blocking call stays in C, where Python cannot raise @c KeyboardInterrupt. */
    ucall_py_interrupt_period_microseconds_k = 100000,
};

/** One argument a verb takes and the slot its value lands in, kept alive by the caller; a skipped
 *  one stays NULL. */
typedef struct ucall_py_argument_t {

    /** The keyword spelling, which also names the argument in every refusal. */
    char const* name;

    /** Where the value lands. */
    PyObject** value;
} ucall_py_argument_t;

/**
 *  @brief Binds a fast call's arguments, refusing unknown names, duplicates and missing ones.
 *
 *  The first @p required arguments bind by position alone and must be given; the ones after them
 *  up to @p positional_max bind by position or by name; the rest bind by name alone.
 *
 *  @return 0 on success, -1 with a @c TypeError set otherwise.
 */
int ucall_py_parse_fast(char const* verb, PyObject* const* values, Py_ssize_t values_count, PyObject* names,
                        Py_ssize_t required, Py_ssize_t positional_max, ucall_py_argument_t const* arguments,
                        size_t count);

/** The constructor counterpart of @c ucall_py_parse_fast, reading a tuple and a dictionary. */
int ucall_py_parse_tuple(char const* verb, PyObject* positional, PyObject* keywords, Py_ssize_t required,
                         Py_ssize_t positional_max, ucall_py_argument_t const* arguments, size_t count);

/** Reads a non-negative integer into @p output, leaving it untouched when @p object is NULL. */
int ucall_py_size_from_object(PyObject* object, char const* field, size_t* output);

/** Views @p object, a @c str as UTF-8 or a @c bytes as is; the view lives as long as the object. */
int ucall_py_text_from_object(PyObject* object, char const* field, ucall_bytes_view_t* view);

/** Copies a 32-byte Noise key out of @p object, refusing any other length. */
int ucall_py_key_from_object(PyObject* object, char const* field, ucall_noise_key_t key);

/** Header lines a call reads: the sequence keeping each line alive and the views over them. */
typedef struct ucall_py_header_lines_t {

    /** The tuple of @c str or @c bytes lines, or NULL for none. */
    PyObject* sequence;

    /** One view per line, over the objects @c sequence keeps alive. */
    ucall_bytes_view_t* views;

    /** Entries in @c views. */
    size_t count;
} ucall_py_header_lines_t;

/** Views every "name: value" line of @p object, a sequence of @c str or @c bytes, or NULL. */
int ucall_py_header_lines_from_object(PyObject* object, ucall_py_header_lines_t* lines);

/** Returns what @c ucall_py_header_lines_from_object took, leaving @p lines empty. */
void ucall_py_header_lines_release(ucall_py_header_lines_t* lines);

/** The name of @p type as its @c tp_name spells it, @c __module__ and @c __qualname__ joined,
 *  or the qualified name alone for a built-in, since the limited API cannot read @c tp_name. */
PyObject* ucall_py_type_name(PyTypeObject* type);

/** Decodes received bytes as UTF-8, keeping invalid bytes recoverable as surrogate escapes. */
PyObject* ucall_py_text_to_object(ucall_bytes_view_t view);

/** A getter of the optional object field at offset @p closure, answering None while it is NULL. */
PyObject* ucall_py_get_optional(PyObject* self, void* closure);

#pragma endregion Arguments

#pragma region Vocabulary

/** A C enum mirrored as an `enum.IntEnum`, its members spelled by a C name table. */
typedef struct ucall_py_enum_mirror_t {

    /** The class name in the module, such as "Status". */
    char const* name;

    /** The class docstring. */
    char const* doc;

    /** The smallest enumerator. */
    int first;

    /** The largest enumerator, or the largest byte for classes, whose registry leaves holes;
     *  values in between without a spelling have no member. */
    int last;

    /** Spells one value, answering "unrecognized" for a gap. */
    char const* (*spell)(int);

    /** The `enum.IntEnum` subclass, built at module init. */
    PyObject* type;
} ucall_py_enum_mirror_t;

/** The outcome of every verb, as `ucall.Status`. */
extern ucall_py_enum_mirror_t ucall_py_status_enum;

/** The I/O implementations, as `ucall.Backend`. */
extern ucall_py_enum_mirror_t ucall_py_backend_enum;

/** The CPU kernel classes, as `ucall.CPUClass`. */
extern ucall_py_enum_mirror_t ucall_py_cpu_class_enum;

/** The transport security modes, as `ucall.Security`. */
extern ucall_py_enum_mirror_t ucall_py_security_enum;

/** The key exchanges of a Noise handshake, as <tt>ucall.KeyExchange</tt>. */
extern ucall_py_enum_mirror_t ucall_py_key_exchange_enum;

/** How an interface sends replies of a page or more, as @c ucall.SendPolicy. */
extern ucall_py_enum_mirror_t ucall_py_send_policy_enum;

/** The HTTP methods, as `ucall.Verb`. */
extern ucall_py_enum_mirror_t ucall_py_verb_enum;

/** When an endpoint's callback runs, as @c ucall.BodyDelivery. */
extern ucall_py_enum_mirror_t ucall_py_body_delivery_enum;

/** The severities of log lines, as @c ucall.LogLevel. */
extern ucall_py_enum_mirror_t ucall_py_log_level_enum;

/** The spellings of log lines, as @c ucall.LogFormat. */
extern ucall_py_enum_mirror_t ucall_py_log_format_enum;

/**
 *  @brief Builds every enum mirror as an `enum.IntEnum` and adds it to @p module.
 *  @return 0 on success, or -1 with an exception set.
 */
int ucall_py_enums_register(PyObject* module);

/** Reads any @c int as a value of @p mirror, which the library refuses if no member holds it. */
int ucall_py_enum_from_object(PyObject* object, char const* field, ucall_py_enum_mirror_t const* mirror, int* value);

/** The member of @p mirror valued @p value, or a plain `int` for a value it does not name. */
PyObject* ucall_py_enum_to_object(ucall_py_enum_mirror_t const* mirror, long value);

/** Reads a class ceiling of @p classes, absent or @c None being the unknown zero that sets none. */
int ucall_py_class_from_object(PyObject* object, char const* field, ucall_py_enum_mirror_t const* classes, int* value);

/** The member of @p classes valued @p value, or @c None for the unknown zero. */
PyObject* ucall_py_class_to_object(ucall_py_enum_mirror_t const* classes, int value);

/** The @c ucall.Error subclass @p status raises, or @c ucall.Error for one without its own. */
PyObject* ucall_py_status_error_type(ucall_status_t status);

/**
 *  @brief Builds one @c ucall.Error subclass per failing status and adds each to @p module.
 *  @return 0 on success, or -1 with an exception set.
 */
int ucall_py_errors_register(PyObject* module);

/** Raises the @c ucall.Error subclass of @p status, spelling the message from the status when C
 *  gave none. */
PyObject* ucall_py_raise_status(ucall_status_t status, char const* message);

/** Returns 0 for a successful outcome, or -1 with its @c ucall.Error raised. */
int ucall_py_raise_outcome(ucall_outcome_t const* outcome);

/** Reports a handler's exception without stopping the poller, re-arming Ctrl+C for Python. */
void ucall_py_report_handler_failure(PyObject* handler);

/** Hands one log line to the Python callable @p context, as a @c ucall_log_t callback, from
 *  whichever thread wrote it. */
void ucall_py_log(ucall_log_level_t level, ucall_bytes_view_t line, void* context);

/**
 *  @brief Reads the @c log, @c log_level and @c log_format arguments into @p log.
 *  @return 0 on success, or -1 with an exception set.
 */
int ucall_py_log_from_objects(PyObject* callback, PyObject* level, PyObject* format, ucall_log_t* log);

/** Calls a Python `peer_authorizer(static_key)`, truthy to admit, from the handshaking thread. */
ucall_status_t ucall_py_authorize_peer(ucall_noise_key_t const* peer_static_key, void* context);

/** @c json.dumps, imported once at module init, for the values yyjson cannot write. */
extern PyObject* ucall_py_json_dumps;

/** Converts a parsed JSON value to Python objects, keeping integers of any width exact. */
PyObject* ucall_py_object_from_json(yyjson_val* value);

/** Serializes @p object as JSON bytes through yyjson, or through @c json.dumps for a value it
 *  cannot write, such as a dict keyed by numbers. */
PyObject* ucall_py_json_from_object(PyObject* object);

/** The address a server without interfaces answers on, exported as `ucall.DEFAULT_ADDRESS`. */
extern char const ucall_py_default_address_k[];

/** The module-level Noise key functions, added to the module at init. */
extern PyMethodDef ucall_py_noise_methods[];

/** `ucall.Error`, a @c RuntimeError carrying a @c Status. */
extern PyTypeObject* ErrorType;
extern PyType_Spec ErrorSpec;

/** `ucall.Interface`, one address a server answers on. */
extern PyTypeObject* InterfaceType;
extern PyType_Spec InterfaceSpec;

/** `ucall.Server`, polled by application threads. */
extern PyTypeObject* ServerType;
extern PyType_Spec ServerSpec;

/** The C handle of @p server, a @c ucall.Server. */
ucall_server_t ucall_py_server_handle(PyObject* server);

/** @c ucall.Request, the handle of a received request, which the server's verbs read and answer. */
extern PyTypeObject* RequestType;
extern PyType_Spec RequestSpec;

/** @c ucall.RequestPart, one part of a multipart request body. */
extern PyTypeObject* RequestPartType;
extern PyType_Spec RequestPartSpec;

/** A view over bytes a request owns, counted among the request's exports. */
extern PyTypeObject* RequestBytesType;
extern PyType_Spec RequestBytesSpec;

/** @c ucall.BodyChunks, the iterator pulling a request's body. */
extern PyTypeObject* BodyChunksType;
extern PyType_Spec BodyChunksSpec;

/** @c ucall.File, a byte range of a descriptor the caller opened, as a reply part. */
extern PyTypeObject* FileType;
extern PyType_Spec FileSpec;

/** @c ucall.Path, a byte range of a file beneath a reply directory, as a reply part. */
extern PyTypeObject* PathType;
extern PyType_Spec PathSpec;

/** @c ucall.Memory, a buffer the event loop sends in place, as a reply part. */
extern PyTypeObject* MemoryType;
extern PyType_Spec MemorySpec;

/** @c ucall.Deferred, the outcome of a reply that may still send memory, file or path parts. */
extern PyTypeObject* DeferredType;
extern PyType_Spec DeferredSpec;

/** @c ucall.ReplyStream, an open streamed reply holding the request its begin moved in. */
extern PyTypeObject* ReplyStreamType;
extern PyType_Spec ReplyStreamSpec;

/** @c ucall.Metrics, where a server sends StatsD datagrams. */
extern PyTypeObject* MetricsType;
extern PyType_Spec MetricsSpec;

/** @c ucall.PooledBatchEndpoint, the handle of one pooled batching route the server drains. */
extern PyTypeObject* PooledBatchEndpointType;
extern PyType_Spec PooledBatchEndpointSpec;

/** @c ucall.LocalBatchEndpoint, one local batching route, which only counts. */
extern PyTypeObject* LocalBatchEndpointType;
extern PyType_Spec LocalBatchEndpointSpec;

/** The context of one plain route: its handler and the parameter table resolved at registration. */
extern PyTypeObject* EndpointType;
extern PyType_Spec EndpointSpec;

/** `ucall.Client`, owned by the thread that created it. */
extern PyTypeObject* ClientType;
extern PyType_Spec ClientSpec;

/** `ucall.Completed`, the final result of one client call. */
extern PyTypeObject* CompletedType;
extern PyType_Spec CompletedSpec;

/** `ucall.Response`, one received response. */
extern PyTypeObject* ResponseType;
extern PyType_Spec ResponseSpec;

/** @c ucall.ResponseBodyChunks, the iterator pulling a streamed response's body. */
extern PyTypeObject* ResponseBodyChunksType;
extern PyType_Spec ResponseBodyChunksSpec;

/** A view over bytes a response pulled, counted among the response's exports. */
extern PyTypeObject* ResponseBytesType;
extern PyType_Spec ResponseBytesSpec;

/** The coroutine @c ucall._until_final makes of @p pending and @p finish, bound methods
 *  of one owner: it re-polls @p pending once per turn of the running loop, so no thread
 *  ever waits on the library. */
PyObject* ucall_py_until_final(PyObject* pending, PyObject* finish);

#pragma endregion Vocabulary

#endif // UNUM_UCALL_PYTHON_LIB_H
