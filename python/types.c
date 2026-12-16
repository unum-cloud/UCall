/**
 *  @file python/types.c
 *  @author Ash Vardanian
 *  @date January 30, 2023
 *  @brief The shared vocabulary of `ucall.lib`: statuses and enums, `Error`, and Noise keys.
 */
#include "lib.h"

#pragma region Enums

static char const* spell_status(int value) { return ucall_status_name((ucall_status_t)value); }
static char const* spell_backend(int value) { return ucall_io_backend_name((ucall_io_backend_t)value); }
static char const* spell_cpu_class(int value) { return ucall_cpu_class_name((ucall_cpu_class_t)value); }
static char const* spell_key_exchange(int value) { return ucall_key_exchange_name((ucall_key_exchange_t)value); }

/** The C interface spells neither security modes nor verbs, so this module does, in value order. */
static char const* spell_security(int value) {
    static char const* const names[] = {"none", "noise-xx", "noise-ik", "noise-kk"};
    return names[value];
}

static char const* spell_send_policy(int value) {
    static char const* const names[] = {"automatic", "zero-copy", "copying"};
    return names[value];
}

static char const* spell_verb(int value) {
    static char const* const names[] = {"unknown", "get", "post", "put", "delete", "patch", "head", "options", "any"};
    return names[value];
}

static char const* spell_body_delivery(int value) {
    static char const* const names[] = {"buffered", "streamed"};
    return names[value];
}

static char const* spell_log_level(int value) {
    static char const* const names[] = {"debug", "info", "warning", "error", "fatal"};
    return names[value];
}

static char const* spell_log_format(int value) {
    static char const* const names[] = {"human", "json"};
    return names[value];
}

static char const doc_Status[] =                                                 //
    "Status(value)\n"                                                            //
    "\n"                                                                         //
    "The outcome of a verb, which `Error.status` and `Completed.status` hold.\n" //
    "\n"                                                                         //
    "Example:\n"                                                                 //
    "  >>> ucall.Status.CONTENDED.name\n"                                        //
    "  'CONTENDED'";

static char const doc_Backend[] =                                                                  //
    "Backend(value)\n"                                                                             //
    "\n"                                                                                           //
    "An I/O implementation for `Server` and `Client`; `AUTOMATIC` picks the best one available.\n" //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> ucall.Server(ucall.Interface(\"127.0.0.1:0\"), backend=ucall.Backend.POSIX).backend\n"  //
    "  <Backend.POSIX: 1>";

static char const doc_CPUClass[] =                                                               //
    "CPUClass(value)\n"                                                                          //
    "\n"                                                                                         //
    "A bundle of CPU kernels for `Server` and `Client`, named as a ceiling; `None` sets none.\n" //
    "\n"                                                                                         //
    "Example:\n"                                                                                 //
    "  >>> interface = ucall.Interface(\"127.0.0.1:0\")\n"                                       //
    "  >>> server = ucall.Server(interface, cpu_class_ceiling=ucall.CPUClass.SERIAL)\n"          //
    "  >>> server.cpu_class_ceiling\n"                                                           //
    "  <CPUClass.SERIAL: 1>";

static char const doc_Security[] =                                                             //
    "Security(value)\n"                                                                        //
    "\n"                                                                                       //
    "Transport encryption of an `Interface` or a client call: plaintext or a Noise pattern.\n" //
    "\n"                                                                                       //
    "Example:\n"                                                                               //
    "  >>> ucall.Security[\"NOISE_XX\"]\n"                                                     //
    "  <Security.NOISE_XX: 1>";

static char const doc_KeyExchange[] =                                                       //
    "KeyExchange(value)\n"                                                                  //
    "\n"                                                                                    //
    "The key exchange of a Noise handshake, which both sides must match. The default,\n"    //
    "`X25519_MLKEM768`, keeps recorded traffic private unless both X25519 and ML-KEM-768\n" //
    "break; `X25519` alone speaks to standard Noise peers.\n"                               //
    "\n"                                                                                    //
    "Example:\n"                                                                            //
    "  >>> ucall.KeyExchange[\"X25519\"]\n"                                                 //
    "  <KeyExchange.X25519: 1>";

static char const doc_SendPolicy[] =                                                               //
    "SendPolicy(value)\n"                                                                          //
    "\n"                                                                                           //
    "How an `Interface` sends replies of a page or more: copied to peers on this host, whose\n"    //
    "delivery copies anyway, and pinned for the rest, or pinned or copied for every peer.\n"       //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> ucall.Interface(\"127.0.0.1:0\", send_policy=ucall.SendPolicy.ZERO_COPY).send_policy\n" //
    "  <SendPolicy.ZERO_COPY: 1>";

static char const doc_Verb[] =                                                                 //
    "Verb(value)\n"                                                                            //
    "\n"                                                                                       //
    "An HTTP method; `ANY` registers an endpoint for every method and never arrives itself.\n" //
    "\n"                                                                                       //
    "Example:\n"                                                                               //
    "  >>> ucall.Verb.POST == 2\n"                                                             //
    "  True";

static char const doc_BodyDelivery[] =                                                           //
    "BodyDelivery(value)\n"                                                                      //
    "\n"                                                                                         //
    "When a body is handed over: once it is buffered, or at headers time with the body pulled\n" //
    "through `Server.request_body_chunks` on a server and `Client.response_body_chunks` on a\n"  //
    "client.\n"                                                                                  //
    "\n"                                                                                         //
    "Example:\n"                                                                                 //
    "  >>> @server.post(\"/upload\", body_delivery=ucall.BodyDelivery.STREAMED)\n"               //
    "  ... def upload(server: ucall.Server, request: ucall.Request):\n"                          //
    "  ...     uploads.put_nowait(request)  # a coroutine pulls and replies between rounds";

static char const doc_LogFormat[] =                                                         //
    "LogFormat(value)\n"                                                                    //
    "\n"                                                                                    //
    "How the library spells a log line: as human-readable fields, or as one JSON object.\n" //
    "\n"                                                                                    //
    "Example:\n"                                                                            //
    "  >>> ucall.LogFormat.JSON\n"                                                          //
    "  <LogFormat.JSON: 1>";

static char const doc_LogLevel[] =                                                           //
    "LogLevel(value)\n"                                                                      //
    "\n"                                                                                     //
    "The severity of a line the `Server` log callback receives, from the most verbose up.\n" //
    "\n"                                                                                     //
    "Example:\n"                                                                             //
    "  >>> ucall.LogLevel.WARNING > ucall.LogLevel.INFO\n"                                   //
    "  True";

ucall_py_enum_mirror_t ucall_py_status_enum = {
    "Status", doc_Status, ucall_status_success_k, ucall_status_would_block_k, spell_status, NULL,
};
ucall_py_enum_mirror_t ucall_py_backend_enum = {
    "Backend", doc_Backend, ucall_io_backend_automatic_k, ucall_io_backend_windows_rio_k, spell_backend, NULL,
};
ucall_py_enum_mirror_t ucall_py_cpu_class_enum = {
    "CPUClass", doc_CPUClass, ucall_cpu_class_serial_k, UINT8_MAX, spell_cpu_class, NULL,
};
ucall_py_enum_mirror_t ucall_py_security_enum = {
    "Security", doc_Security, ucall_security_none_k, ucall_security_noise_kk_k, spell_security, NULL,
};
ucall_py_enum_mirror_t ucall_py_key_exchange_enum = {
    "KeyExchange",
    doc_KeyExchange,
    ucall_key_exchange_x25519_mlkem768_k,
    ucall_key_exchange_x25519_k,
    spell_key_exchange,
    NULL,
};
ucall_py_enum_mirror_t ucall_py_send_policy_enum = {
    "SendPolicy", doc_SendPolicy, ucall_send_policy_automatic_k, ucall_send_policy_copying_k, spell_send_policy, NULL,
};
ucall_py_enum_mirror_t ucall_py_verb_enum = {
    "Verb", doc_Verb, ucall_verb_unknown_k, ucall_verb_any_k, spell_verb, NULL,
};
ucall_py_enum_mirror_t ucall_py_body_delivery_enum = {
    "BodyDelivery",
    doc_BodyDelivery,
    ucall_body_delivery_buffered_k,
    ucall_body_delivery_streamed_k,
    spell_body_delivery,
    NULL,
};
ucall_py_enum_mirror_t ucall_py_log_level_enum = {
    "LogLevel", doc_LogLevel, ucall_log_level_debug_k, ucall_log_level_fatal_k, spell_log_level, NULL,
};
ucall_py_enum_mirror_t ucall_py_log_format_enum = {
    "LogFormat", doc_LogFormat, ucall_log_format_human_k, ucall_log_format_json_k, spell_log_format, NULL,
};

#pragma endregion Enums

#pragma region Errors

static char const doc_Error[] =                                                     //
    "Error(status, message, /)\n"                                                   //
    "\n"                                                                            //
    "A failed verb, raised with the `Status` it reported and a static detail.\n"    //
    "\n"                                                                            //
    "Each failing status raises its own subclass, like `ConnectionFailedError`,\n"  //
    "which derives the built-in naming the same fault, here `ConnectionError`.\n"   //
    "\n"                                                                            //
    "Args:\n"                                                                       //
    "  status (Status): The failure, such as `Status.CONTENDED`.\n"                 //
    "  message (str): The detail of the failure, or the status name without one.\n" //
    "\n"                                                                            //
    "Example:\n"                                                                    //
    "  >>> error = ucall.Error(ucall.Status.TIMEOUT, \"no reply\")\n"               //
    "  >>> error.status, error.message, str(error)\n"                               //
    "  (<Status.TIMEOUT: 22>, 'no reply', 'TIMEOUT: no reply')";

static PyObject* Error_get_status(PyObject* self, void* closure) {
    (void)closure;
    PyObject* const args = PyException_GetArgs(self);
    PyObject* const status = Py_NewRef(args && PyTuple_Size(args) >= 1 ? PyTuple_GetItem(args, 0) : Py_None);
    Py_XDECREF(args);
    return status;
}

static PyObject* Error_get_message(PyObject* self, void* closure) {
    (void)closure;
    PyObject* const args = PyException_GetArgs(self);
    PyObject* const message = Py_NewRef(args && PyTuple_Size(args) >= 2 ? PyTuple_GetItem(args, 1) : Py_None);
    Py_XDECREF(args);
    return message;
}

static PyObject* Error_str(PyObject* self) {
    PyObject* const args = PyException_GetArgs(self);
    if (!args || PyTuple_Size(args) != 2) {
        PyObject* const text = PyObject_Str(args ? args : Py_None);
        Py_XDECREF(args);
        return text;
    }
    PyObject* const status = PyTuple_GetItem(args, 0);
    PyObject* const name = PyLong_Check(status) ? PyObject_GetAttrString(status, "name") : NULL;
    if (!name) PyErr_Clear();
    PyObject* const text = PyUnicode_FromFormat("%S: %S", name ? name : status, PyTuple_GetItem(args, 1));
    Py_XDECREF(name);
    Py_DECREF(args);
    return text;
}

/** Collects through @c RuntimeError, visiting the heap type every instance holds. */
static int Error_traverse(PyObject* self, visitproc visit, void* arg) {
    Py_VISIT(Py_TYPE(self));
    return ((traverseproc)PyType_GetSlot((PyTypeObject*)PyExc_RuntimeError, Py_tp_traverse))(self, visit, arg);
}

/** Frees through @c RuntimeError, which leaves the reference to the heap type to this one. */
static void Error_dealloc(PyObject* self) {
    PyTypeObject* const type = Py_TYPE(self);
    ((destructor)PyType_GetSlot((PyTypeObject*)PyExc_RuntimeError, Py_tp_dealloc))(self);
    Py_DECREF(type);
}

static PyGetSetDef Error_getset[] = {
    {"status", Error_get_status, NULL, "The `Status` of the failure.", NULL},
    {"message", Error_get_message, NULL, "The detail of the failure.", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyType_Slot Error_slots[] = {
    {Py_tp_doc, (void*)doc_Error},         {Py_tp_str, (void*)Error_str}, {Py_tp_traverse, (void*)Error_traverse},
    {Py_tp_dealloc, (void*)Error_dealloc}, {Py_tp_getset, Error_getset},  {0, NULL},
};

PyType_Spec ErrorSpec = {
    .name = "ucall.Error",
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Error_slots,
};

PyTypeObject* ErrorType = NULL;

/** The class each failing status raises, indexed by status; success and deferred never raise. */
static PyObject* status_error_types[ucall_status_would_block_k + 1];

/** One failing status, the dotted name of the class it raises, the built-in naming the same
 *  fault or NULL when none does, and its doc. */
static struct {
    ucall_status_t status;
    char const* name;
    PyObject** builtin;
    char const* doc;
} const status_errors[] = {
    {ucall_status_out_of_memory_k, "ucall.OutOfMemoryError", &PyExc_MemoryError,
     "An allocation could not be satisfied."},
    {ucall_status_io_k, "ucall.InputOutputError", &PyExc_OSError,
     "A file or socket could not be opened, read, written, or closed."},
    {ucall_status_malformed_k, "ucall.MalformedError", &PyExc_ValueError,
     "The peer sent bytes that do not decode as the expected protocol."},
    {ucall_status_internal_k, "ucall.InternalError", NULL,
     "The library violated its contract, which points at a defect."},
    {ucall_status_overflow_k, "ucall.CapacityOverflowError", &PyExc_OverflowError,
     "A requested size exceeds the representable range."},
    {ucall_status_uninitialized_k, "ucall.UninitializedError", NULL,
     "The call needs a handle that was never initialized."},
    {ucall_status_contended_k, "ucall.ContendedError", &PyExc_BufferError,
     "The call was refused rather than waited for, like a submission to a full client."},
    {ucall_status_unsupported_k, "ucall.UnsupportedError", &PyExc_NotImplementedError,
     "The build, backend, or machine does not implement the requested feature."},
    {ucall_status_invalid_argument_k, "ucall.InvalidArgumentError", &PyExc_ValueError,
     "An argument is missing, out of range, or contradicts another argument."},
    {ucall_status_not_found_k, "ucall.NotFoundError", &PyExc_KeyError,
     "The requested endpoint, header, parameter, or file does not exist."},
    {ucall_status_already_exists_k, "ucall.AlreadyExistsError", &PyExc_ValueError,
     "An endpoint with the same template and verb is already registered."},
    {ucall_status_connection_failed_k, "ucall.ConnectionFailedError", &PyExc_ConnectionError,
     "DNS lookup or connection establishment failed."},
    {ucall_status_connection_closed_k, "ucall.ConnectionClosedError", &PyExc_ConnectionError,
     "The connection closed before the exchange completed."},
    {ucall_status_timeout_k, "ucall.TimeoutError", &PyExc_TimeoutError,
     "The exchange did not finish within its deadline."},
    {ucall_status_handshake_failed_k, "ucall.HandshakeFailedError", NULL,
     "The Noise handshake failed to authenticate or agree on keys."},
    {ucall_status_peer_rejected_k, "ucall.PeerRejectedError", NULL,
     "The peer authorizer declined the authenticated static key."},
    {ucall_status_would_block_k, "ucall.WouldBlockError", &PyExc_BlockingIOError,
     "Nothing was ready, like a body pull on the polling thread before any bytes arrived."},
};

PyObject* ucall_py_status_error_type(ucall_status_t status) {
    PyObject* const type = (size_t)status < sizeof(status_error_types) / sizeof(status_error_types[0])
                               ? status_error_types[status]
                               : NULL;
    return type ? type : (PyObject*)ErrorType;
}

int ucall_py_errors_register(PyObject* module) {
    for (size_t row = 0; row != sizeof(status_errors) / sizeof(status_errors[0]); ++row) {
        PyObject* const bases = status_errors[row].builtin
                                    ? PyTuple_Pack(2, (PyObject*)ErrorType, *status_errors[row].builtin)
                                    : Py_NewRef((PyObject*)ErrorType);
        if (!bases) return -1;
        PyObject* const type = PyErr_NewExceptionWithDoc(status_errors[row].name, status_errors[row].doc, bases, NULL);
        Py_DECREF(bases);
        if (!type) return -1;
        status_error_types[status_errors[row].status] = type;
        if (PyModule_AddObjectRef(module, status_errors[row].name + sizeof("ucall.") - 1, type) < 0) return -1;
    }
    return 0;
}

#pragma endregion Errors

#pragma region Noise Keys

ucall_status_t ucall_py_authorize_peer(ucall_noise_key_t const* peer_static_key, void* context) {
    PyGILState_STATE const state = PyGILState_Ensure();
    PyObject* const authorizer = (PyObject*)context;
    PyObject* const key = PyBytes_FromStringAndSize((char const*)*peer_static_key, sizeof(ucall_noise_key_t));
    PyObject* const verdict = key ? PyObject_Vectorcall(authorizer, &key, 1, NULL) : NULL;
    int const admitted = verdict ? PyObject_IsTrue(verdict) : -1;
    if (admitted < 0) ucall_py_report_handler_failure(authorizer);
    Py_XDECREF(verdict);
    Py_XDECREF(key);
    PyGILState_Release(state);
    return admitted == 1 ? ucall_status_success_k : ucall_status_peer_rejected_k;
}

static char const doc_generate_noise_keypair[] =                                          //
    "generate_noise_keypair() -> tuple[bytes, bytes]\n"                                   //
    "\n"                                                                                  //
    "Draws a fresh Noise identity from the operating system's entropy.\n"                 //
    "\n"                                                                                  //
    "Returns:\n"                                                                          //
    "  tuple[bytes, bytes]: The 32-byte private key, for `Interface` and `Client`, and\n" //
    "    the 32-byte public key that peer authorizers compare.\n"                         //
    "\n"                                                                                  //
    "Raises:\n"                                                                           //
    "  Error: The operating system refused the entropy.\n"                                //
    "\n"                                                                                  //
    "Example:\n"                                                                          //
    "  >>> private_key, public_key = ucall.generate_noise_keypair()\n"                    //
    "  >>> len(private_key), len(public_key)\n"                                           //
    "  (32, 32)";

static PyObject* api_generate_noise_keypair(PyObject* module, PyObject* unused) {
    (void)module, (void)unused;
    ucall_noise_key_t private_key, public_key;
    ucall_outcome_t outcome = {0};
    ucall_noise_key_generate_t generate = {&outcome, &private_key, &public_key};
    ucall_noise_key_generate(&generate);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    PyObject* const private_bytes = PyBytes_FromStringAndSize((char const*)private_key, sizeof(private_key));
    memset(private_key, 0, sizeof(private_key));
    PyObject* const public_bytes = PyBytes_FromStringAndSize((char const*)public_key, sizeof(public_key));
    PyObject* const pair = private_bytes && public_bytes ? PyTuple_Pack(2, private_bytes, public_bytes) : NULL;
    Py_XDECREF(private_bytes);
    Py_XDECREF(public_bytes);
    return pair;
}

static char const doc_derive_noise_public_key[] =                                        //
    "derive_noise_public_key(private_key, /) -> bytes\n"                                 //
    "\n"                                                                                 //
    "Recovers the public half of a stored Noise private key.\n"                          //
    "\n"                                                                                 //
    "Args:\n"                                                                            //
    "  private_key (bytes): The 32-byte private key.\n"                                  //
    "\n"                                                                                 //
    "Returns:\n"                                                                         //
    "  bytes: The 32-byte public key, as a peer authorizer on the other side sees it.\n" //
    "\n"                                                                                 //
    "Raises:\n"                                                                          //
    "  ValueError: `private_key` is not 32 bytes long.\n"                                //
    "\n"                                                                                 //
    "Example:\n"                                                                         //
    "  >>> private_key, public_key = ucall.generate_noise_keypair()\n"                   //
    "  >>> ucall.derive_noise_public_key(private_key) == public_key\n"                   //
    "  True";

static PyObject* api_derive_noise_public_key(PyObject* module, PyObject* private_key) {
    (void)module;
    ucall_noise_key_t private_bytes, public_key;
    if (ucall_py_key_from_object(private_key, "private_key", private_bytes) != 0) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_noise_key_derive_t derive = {&outcome, (ucall_noise_key_t const*)&private_bytes, &public_key};
    ucall_noise_key_derive(&derive);
    memset(private_bytes, 0, sizeof(private_bytes));
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return PyBytes_FromStringAndSize((char const*)public_key, sizeof(public_key));
}

PyMethodDef ucall_py_noise_methods[] = {
    {"generate_noise_keypair", api_generate_noise_keypair, METH_NOARGS, doc_generate_noise_keypair},
    {"derive_noise_public_key", api_derive_noise_public_key, METH_O, doc_derive_noise_public_key},
    {NULL, NULL, 0, NULL},
};

#pragma endregion Noise Keys
