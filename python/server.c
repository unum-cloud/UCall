/**
 *  @file python/server.c
 *  @author Ash Vardanian
 *  @date January 30, 2023
 *  @brief The serving half of @c ucall.lib: interfaces, servers, requests and batch endpoints.
 */

#include "lib.h"

char const ucall_py_default_address_k[] = "127.0.0.1:8545";

#pragma region Interface

typedef struct Interface {
    PyObject ob_base;

    /** The "host:port" to listen on, a @c str. */
    PyObject* address;

    /** The device to pin to, a @c str, or NULL. */
    PyObject* device_name;

    /** The 32-byte Noise identity, a @c bytes, or NULL. */
    PyObject* noise_private_key;

    /** The callable vetting Noise peers, or NULL. */
    PyObject* peer_authorizer;

    /** The initiator's 32-byte static public key, a @c bytes, which KK requires, or NULL. */
    PyObject* noise_peer_key;

    /** The 32-byte secret every client also holds, a @c bytes, or NULL. */
    PyObject* noise_pre_shared_key;

    /** The directories path parts resolve beneath, by position: a tuple of @c str or @c bytes. */
    PyObject* reply_directories;

    /** The encryption of accepted connections. */
    ucall_security_t security;

    /** The key exchange of Noise handshakes. */
    ucall_key_exchange_t key_exchange;

    /** How replies of a page or more leave. */
    ucall_send_policy_t send_policy;

    /** The requested loops; zero lets the library choose. */
    Py_ssize_t event_loops;

    /** The open-connection budget. */
    Py_ssize_t max_concurrent_connections;

    /** The requests one connection holds at once; zero means one. */
    Py_ssize_t max_pipelined_requests;

    /** The largest request head and buffered body; zero takes the kernel's receive buffer. */
    Py_ssize_t max_request_bytes;

    /** A listening socket to accept on instead of binding @c address, or -1 to bind. */
    intptr_t descriptor;
} Interface;

static char const doc_Interface[] =                                                                 //
    "Interface(address=\"\", *, descriptor=None, device_name=None, security=Security.NONE,\n"       //
    "    noise_private_key=None, peer_authorizer=None, noise_peer_key=None,\n"                      //
    "    noise_pre_shared_key=None, key_exchange=KeyExchange.X25519_MLKEM768, event_loops=0,\n"     //
    "    max_concurrent_connections=1024, max_pipelined_requests=0, max_request_bytes=0,\n"         //
    "    reply_directories=(), send_policy=SendPolicy.AUTOMATIC)\n"                                 //
    "\n"                                                                                            //
    "One address a server answers on, with the security and admission of what arrives there.\n"     //
    "\n"                                                                                            //
    "Args:\n"                                                                                       //
    "  address (str): The \"host:port\" to listen on; port 0 takes a free one, which\n"             //
    "    `Server.addresses` reports. Required unless `descriptor` is given.\n"                      //
    "  descriptor (int | socket.socket, optional): A listening stream socket to accept on\n"        //
    "    instead, such as an AF_UNIX one; the server accepts on duplicates and never closes it.\n"  //
    "  device_name (str, optional): A network device to pin the socket to, such as \"eth0\";\n"     //
    "    None binds by address alone.\n"                                                            //
    "  security (Security, optional): Encryption of accepted connections. Defaults to\n"            //
    "    `Security.NONE`.\n"                                                                        //
    "  noise_private_key (bytes, optional): The 32-byte Noise identity, required under Noise.\n"    //
    "  peer_authorizer (Callable[[bytes], bool], optional): Admits a Noise peer by its 32-byte\n"   //
    "    static key, required under `Security.NOISE_XX`; None admits every peer.\n"                 //
    "  noise_peer_key (bytes, optional): The one caller's 32-byte static public key, required\n"    //
    "    under `Security.NOISE_KK`.\n"                                                              //
    "  noise_pre_shared_key (bytes, optional): A 32-byte secret every client also holds, mixed\n"   //
    "    first into each handshake; refused under `Security.NONE`, and never read back.\n"          //
    "  key_exchange (KeyExchange, optional): The Noise key exchange, which clients must match.\n"   //
    "    Defaults to `KeyExchange.X25519_MLKEM768`.\n"                                              //
    "  event_loops (int, optional): Loops accepting here; 0 takes one for an address and one per\n" //
    "    receive queue for a device.\n"                                                             //
    "  max_concurrent_connections (int, optional): Connections open at once. Defaults to 1024.\n"   //
    "  max_pipelined_requests (int, optional): Requests one connection holds before the server\n"   //
    "    stops reading from it; 0 means one.\n"                                                     //
    "  max_request_bytes (int, optional): The largest request head and buffered body, past which\n" //
    "    the reply is 413; 0 takes the largest receive buffer the kernel grants a socket.\n"        //
    "  reply_directories (Sequence[str | bytes | os.PathLike], optional): The directories a\n"      //
    "    `Path` part names by position, each opened once by the server.\n"                          //
    "  send_policy (SendPolicy, optional): How replies of a page or more leave. Defaults to\n"      //
    "    `SendPolicy.AUTOMATIC`, copying to peers on this host and pinning for the rest.\n"         //
    "\n"                                                                                            //
    "Raises:\n"                                                                                     //
    "  TypeError: An argument of the wrong type.\n"                                                 //
    "  ValueError: A key other than 32 bytes long.\n"                                               //
    "\n"                                                                                            //
    "Example:\n"                                                                                    //
    "  >>> interface = ucall.Interface(\"127.0.0.1:0\", max_concurrent_connections=64,\n"           //
    "  ...     max_pipelined_requests=16)\n"                                                        //
    "  >>> interface.max_concurrent_connections, interface.security\n"                              //
    "  (64, <Security.NONE: 0>)";

/** The reply directories as a tuple of @c os.fspath results, each a @c str or a @c bytes. */
static PyObject* interface_directories(PyObject* object) {
    if (!object || object == Py_None) return PyTuple_New(0);
    if (PyUnicode_Check(object) || PyBytes_Check(object)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name)
            PyErr_Format(PyExc_TypeError, "'reply_directories' takes a sequence of paths, got one %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    PyObject* const listed = PySequence_Tuple(object);
    if (!listed) return NULL;
    Py_ssize_t const count = PyTuple_Size(listed);
    PyObject* paths = PyTuple_New(count);
    for (Py_ssize_t index = 0; paths && index != count; ++index) {
        PyObject* const path = PyOS_FSPath(PyTuple_GetItem(listed, index));
        if (path) PyTuple_SetItem(paths, index, path);
        else Py_CLEAR(paths);
    }
    Py_DECREF(listed);
    return paths;
}

static PyObject* Interface_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject *address = NULL, *descriptor = NULL, *device_name = NULL, *security = NULL, *noise_private_key = NULL,
             *peer_authorizer = NULL, *noise_peer_key = NULL, *noise_pre_shared_key = NULL, *key_exchange = NULL,
             *event_loops = NULL, *max_concurrent_connections = NULL, *max_pipelined_requests = NULL,
             *max_request_bytes = NULL, *reply_directories = NULL, *send_policy = NULL;
    ucall_py_argument_t const arguments[] = {
        {"address", &address},
        {"descriptor", &descriptor},
        {"device_name", &device_name},
        {"security", &security},
        {"noise_private_key", &noise_private_key},
        {"peer_authorizer", &peer_authorizer},
        {"noise_peer_key", &noise_peer_key},
        {"noise_pre_shared_key", &noise_pre_shared_key},
        {"key_exchange", &key_exchange},
        {"event_loops", &event_loops},
        {"max_concurrent_connections", &max_concurrent_connections},
        {"max_pipelined_requests", &max_pipelined_requests},
        {"max_request_bytes", &max_request_bytes},
        {"reply_directories", &reply_directories},
        {"send_policy", &send_policy},
    };
    if (ucall_py_parse_tuple("Interface", positional, keywords, 0, 1, arguments,
                             sizeof(arguments) / sizeof(arguments[0])) != 0)
        return NULL;
    if (address && !PyUnicode_Check(address)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(address));
        if (type_name) PyErr_Format(PyExc_TypeError, "'address' must be str, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    long long listening = -1;
    if (descriptor && descriptor != Py_None) {
        // A `socket.socket` hands its descriptor over through `fileno()`, as `select` takes it.
        PyObject* const number = PyLong_Check(descriptor) ? Py_NewRef(descriptor)
                                                          : PyObject_CallMethod(descriptor, "fileno", NULL);
        listening = number ? PyLong_AsLongLong(number) : -1;
        Py_XDECREF(number);
        if (PyErr_Occurred() || listening < 0) {
            if (!PyErr_Occurred()) PyErr_SetString(PyExc_ValueError, "'descriptor' must name an open socket");
            return NULL;
        }
    }
    else if (!address || PyUnicode_GetLength(address) == 0)
        return PyErr_Format(PyExc_TypeError, "Interface() needs an 'address' or a 'descriptor'");
    if (device_name == Py_None) device_name = NULL;
    if (device_name && !PyUnicode_Check(device_name)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(device_name));
        if (type_name) PyErr_Format(PyExc_TypeError, "'device_name' must be str or None, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    if (noise_private_key == Py_None) noise_private_key = NULL;
    ucall_noise_key_t key_check;
    if (noise_private_key && ucall_py_key_from_object(noise_private_key, "noise_private_key", key_check) != 0)
        return NULL;
    if (noise_peer_key == Py_None) noise_peer_key = NULL;
    if (noise_peer_key && ucall_py_key_from_object(noise_peer_key, "noise_peer_key", key_check) != 0) return NULL;
    if (noise_pre_shared_key == Py_None) noise_pre_shared_key = NULL;
    if (noise_pre_shared_key && ucall_py_key_from_object(noise_pre_shared_key, "noise_pre_shared_key", key_check) != 0)
        return NULL;
    if (peer_authorizer == Py_None) peer_authorizer = NULL;
    if (peer_authorizer && !PyCallable_Check(peer_authorizer)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(peer_authorizer));
        if (type_name) PyErr_Format(PyExc_TypeError, "'peer_authorizer' must be callable, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    int security_value = ucall_security_none_k, key_exchange_value = ucall_key_exchange_x25519_mlkem768_k,
        send_policy_value = ucall_send_policy_automatic_k;
    size_t loops = 0, budget = 1024, pipelined = 0, request_bytes = 0;
    if (ucall_py_enum_from_object(security, "security", &ucall_py_security_enum, &security_value) != 0 ||
        ucall_py_enum_from_object(key_exchange, "key_exchange", &ucall_py_key_exchange_enum, &key_exchange_value) !=
            0 ||
        ucall_py_enum_from_object(send_policy, "send_policy", &ucall_py_send_policy_enum, &send_policy_value) != 0 ||
        ucall_py_size_from_object(event_loops, "event_loops", &loops) != 0 ||
        ucall_py_size_from_object(max_concurrent_connections, "max_concurrent_connections", &budget) != 0 ||
        ucall_py_size_from_object(max_pipelined_requests, "max_pipelined_requests", &pipelined) != 0 ||
        ucall_py_size_from_object(max_request_bytes, "max_request_bytes", &request_bytes) != 0)
        return NULL;
    PyObject* const directories = interface_directories(reply_directories);
    if (!directories) return NULL;

    PyObject* const named = address ? Py_NewRef(address) : PyUnicode_FromString("");
    Interface* const self = named ? (Interface*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0) : NULL;
    if (!self) {
        Py_DECREF(directories);
        Py_XDECREF(named);
        return NULL;
    }
    self->address = named;
    self->descriptor = (intptr_t)listening;
    self->device_name = Py_XNewRef(device_name);
    self->noise_private_key = Py_XNewRef(noise_private_key);
    self->peer_authorizer = Py_XNewRef(peer_authorizer);
    self->noise_peer_key = Py_XNewRef(noise_peer_key);
    self->noise_pre_shared_key = Py_XNewRef(noise_pre_shared_key);
    self->reply_directories = directories;
    self->security = (ucall_security_t)security_value;
    self->key_exchange = (ucall_key_exchange_t)key_exchange_value;
    self->send_policy = (ucall_send_policy_t)send_policy_value;
    self->event_loops = (Py_ssize_t)loops;
    self->max_concurrent_connections = (Py_ssize_t)budget;
    self->max_pipelined_requests = (Py_ssize_t)pipelined;
    self->max_request_bytes = (Py_ssize_t)request_bytes;
    return (PyObject*)self;
}

static int Interface_traverse(Interface* self, visitproc visit, void* arg) {
    Py_VISIT(Py_TYPE((PyObject*)self));
    Py_VISIT(self->peer_authorizer);
    return 0;
}

static int Interface_clear(Interface* self) {
    Py_CLEAR(self->peer_authorizer);
    return 0;
}

static void Interface_dealloc(Interface* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    PyObject_GC_UnTrack(self);
    Interface_clear(self);
    Py_CLEAR(self->address);
    Py_CLEAR(self->device_name);
    Py_CLEAR(self->noise_private_key);
    Py_CLEAR(self->noise_peer_key);
    Py_CLEAR(self->noise_pre_shared_key);
    Py_CLEAR(self->reply_directories);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyObject* Interface_get_security(Interface* self, [[maybe_unused]] void* closure) {
    return ucall_py_enum_to_object(&ucall_py_security_enum, self->security);
}

static PyObject* Interface_get_key_exchange(Interface* self, [[maybe_unused]] void* closure) {
    return ucall_py_enum_to_object(&ucall_py_key_exchange_enum, self->key_exchange);
}

static PyObject* Interface_get_send_policy(Interface* self, [[maybe_unused]] void* closure) {
    return ucall_py_enum_to_object(&ucall_py_send_policy_enum, self->send_policy);
}

static PyMemberDef Interface_members[] = {
    {"address", Py_T_OBJECT_EX, offsetof(Interface, address), Py_READONLY, "The \"host:port\" to listen on."},
    {"event_loops", Py_T_PYSSIZET, offsetof(Interface, event_loops), Py_READONLY, "Requested loops; 0 chooses."},
    {"max_concurrent_connections", Py_T_PYSSIZET, offsetof(Interface, max_concurrent_connections), Py_READONLY,
     "Connections open at once."},
    {"max_pipelined_requests", Py_T_PYSSIZET, offsetof(Interface, max_pipelined_requests), Py_READONLY,
     "Requests one connection holds at once; 0 means one."},
    {"max_request_bytes", Py_T_PYSSIZET, offsetof(Interface, max_request_bytes), Py_READONLY,
     "The largest request head and buffered body; 0 takes the kernel's receive buffer."},
    {"reply_directories", Py_T_OBJECT_EX, offsetof(Interface, reply_directories), Py_READONLY,
     "The directories `Path` parts name by position."},
    {NULL, 0, 0, 0, NULL},
};

static PyGetSetDef Interface_getset[] = {
    {"security", (getter)Interface_get_security, NULL, "Encryption of accepted connections.", NULL},
    {"key_exchange", (getter)Interface_get_key_exchange, NULL, "The key exchange of Noise handshakes.", NULL},
    {"send_policy", (getter)Interface_get_send_policy, NULL, "How replies of a page or more leave.", NULL},
    {"device_name", ucall_py_get_optional, NULL, "The pinned device, or None.",
     (void*)offsetof(Interface, device_name)},
    {"noise_private_key", ucall_py_get_optional, NULL, "The 32-byte Noise identity, or None.",
     (void*)offsetof(Interface, noise_private_key)},
    {"peer_authorizer", ucall_py_get_optional, NULL, "The Noise peer vetting, or None.",
     (void*)offsetof(Interface, peer_authorizer)},
    {"noise_peer_key", ucall_py_get_optional, NULL, "The 32-byte static key KK expects, or None.",
     (void*)offsetof(Interface, noise_peer_key)},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyType_Slot Interface_slots[] = {
    {Py_tp_doc, (void*)doc_Interface},
    {Py_tp_new, (void*)Interface_new},
    {Py_tp_traverse, (void*)Interface_traverse},
    {Py_tp_clear, (void*)Interface_clear},
    {Py_tp_dealloc, (void*)Interface_dealloc},
    {Py_tp_members, Interface_members},
    {Py_tp_getset, Interface_getset},
    {0, NULL},
};

PyType_Spec InterfaceSpec = {
    .name = "ucall.Interface",
    .basicsize = sizeof(Interface),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Interface_slots,
};

PyTypeObject* InterfaceType = NULL;

#pragma endregion Interface

#pragma region Metrics

typedef struct Metrics {
    PyObject ob_base;

    /** The StatsD "host:port", a @c str or @c bytes. */
    PyObject* address;

    /** The metric name prefix, a @c str or @c bytes, empty taking "ucall". */
    PyObject* prefix;

    /** Global "key:value" tags, a tuple of @c str or @c bytes. */
    PyObject* tags;

    /** The fraction of finished requests whose latency is reported; zero takes 1.0. */
    double sample_rate;

    /** Microseconds between one event loop's datagrams; zero takes one second. */
    Py_ssize_t interval_microseconds;
} Metrics;

static char const doc_Metrics[] =                                                                    //
    "Metrics(address, sample_rate=0.0, prefix=\"\", tags=(), interval_microseconds=0)\n"             //
    "\n"                                                                                             //
    "Where a `Server` sends StatsD datagrams, each event loop on its own schedule.\n"                //
    "\n"                                                                                             //
    "Args:\n"                                                                                        //
    "  address (str | bytes): The StatsD UDP endpoint, \"host:port\".\n"                             //
    "  sample_rate (float, optional): The fraction of finished requests whose latency is\n"          //
    "    reported, in (0, 1]; 0 takes 1.\n"                                                          //
    "  prefix (str | bytes, optional): The metric name prefix; empty takes \"ucall\".\n"             //
    "  tags (Sequence[str | bytes], optional): Global \"key:value\" tags.\n"                         //
    "  interval_microseconds (int, optional): Microseconds between datagrams; 0 takes one second.\n" //
    "\n"                                                                                             //
    "Example:\n"                                                                                     //
    "  >>> metrics = ucall.Metrics(\"127.0.0.1:8125\", tags=(\"service:inference\",))\n"             //
    "  >>> server = ucall.Server(ucall.Interface(\"127.0.0.1:0\"), metrics=metrics)";

static PyObject* Metrics_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject *address = NULL, *sample_rate = NULL, *prefix = NULL, *tags = NULL, *interval_microseconds = NULL;
    ucall_py_argument_t const arguments[] = {
        {"address", &address},
        {"sample_rate", &sample_rate},
        {"prefix", &prefix},
        {"tags", &tags},
        {"interval_microseconds", &interval_microseconds},
    };
    if (ucall_py_parse_tuple("Metrics", positional, keywords, 1, 5, arguments, 5) != 0) return NULL;
    ucall_bytes_view_t view;
    double rate = 0.0;
    size_t interval = 0;
    if (ucall_py_text_from_object(address, "address", &view) != 0 ||
        (prefix && ucall_py_text_from_object(prefix, "prefix", &view) != 0) ||
        (sample_rate && (rate = PyFloat_AsDouble(sample_rate)) == -1.0 && PyErr_Occurred()) ||
        ucall_py_size_from_object(interval_microseconds, "interval_microseconds", &interval) != 0)
        return NULL;
    PyObject* const tagged = tags ? PySequence_Tuple(tags) : PyTuple_New(0);
    for (Py_ssize_t index = 0; tagged && index != PyTuple_Size(tagged); ++index)
        if (ucall_py_text_from_object(PyTuple_GetItem(tagged, index), "tags", &view) != 0) {
            Py_DECREF(tagged);
            return NULL;
        }
    Metrics* const self = tagged ? (Metrics*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0) : NULL;
    if (!self) {
        Py_XDECREF(tagged);
        return NULL;
    }
    self->address = Py_NewRef(address);
    self->prefix = Py_XNewRef(prefix);
    self->tags = tagged;
    self->sample_rate = rate;
    self->interval_microseconds = (Py_ssize_t)interval;
    return (PyObject*)self;
}

static void Metrics_dealloc(Metrics* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    Py_CLEAR(self->address);
    Py_CLEAR(self->prefix);
    Py_CLEAR(self->tags);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyMemberDef Metrics_members[] = {
    {"address", Py_T_OBJECT_EX, offsetof(Metrics, address), Py_READONLY, "The StatsD \"host:port\"."},
    {"sample_rate", Py_T_DOUBLE, offsetof(Metrics, sample_rate), Py_READONLY, "Latencies reported; 0 takes 1."},
    {"tags", Py_T_OBJECT_EX, offsetof(Metrics, tags), Py_READONLY, "Global \"key:value\" tags."},
    {"interval_microseconds", Py_T_PYSSIZET, offsetof(Metrics, interval_microseconds), Py_READONLY,
     "Microseconds between datagrams."},
    {NULL, 0, 0, 0, NULL},
};

static PyGetSetDef Metrics_getset[] = {
    {"prefix", ucall_py_get_optional, NULL, "The metric name prefix, or None for \"ucall\".",
     (void*)offsetof(Metrics, prefix)},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyType_Slot Metrics_slots[] = {
    {Py_tp_doc, (void*)doc_Metrics},  {Py_tp_new, (void*)Metrics_new}, {Py_tp_dealloc, (void*)Metrics_dealloc},
    {Py_tp_members, Metrics_members}, {Py_tp_getset, Metrics_getset},  {0, NULL},
};

PyType_Spec MetricsSpec = {
    .name = "ucall.Metrics",
    .basicsize = sizeof(Metrics),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Metrics_slots,
};

PyTypeObject* MetricsType = NULL;

#pragma endregion Metrics

#pragma region Requests

/** Whether `stop()` was asked, which `run()` checks between its polling slices. */
typedef enum server_stage_t {
    server_serving_k = 0,
    server_stopping_k,
} server_stage_t;

typedef struct Server {
    PyObject ob_base;

    ucall_server_t handle;

    /** The process-unique number of @c handle, which every @c Request it hands out carries. */
    uint64_t identity;

    /** The @c Interface tuple, keeping each authorizer the C interface reads alive. */
    PyObject* interfaces;

    /** Every endpoint context the C interface reads, an @c Endpoint or a batch endpoint. */
    PyObject* endpoints;

    /** The callable receiving log lines, which the C interface reads and this server keeps alive,
     *  or NULL. */
    PyObject* log;

    /** Advanced by @c stop() from any thread, so every access takes the server's section. */
    server_stage_t stage;
} Server;

/** A received request: a plain handle the server's verbs read and answer, kept anywhere. */
typedef struct Request {
    PyObject ob_base;

    /** The retained C request, NULL once a reply or a release consumed it. */
    ucall_received_http_request_t handle;

    /** The identity of the server that received it, which every verb compares with its own. */
    uint64_t identity;

    /** Live buffer exports over its bytes, each of which a reply or a pull would leave dangling. */
    Py_ssize_t exports;
} Request;

/** The exporter behind a body's, a part's or a chunk's memoryview, counted among its request's
 *  exports. */
typedef struct RequestBytes {
    PyObject ob_base;

    /** The request owning the bytes, kept alive and refusing replies while the view is. */
    Request* request;

    /** The server holding the bytes, kept alive while the view is. */
    Server* server;

    /** The bytes exported. */
    ucall_bytes_view_t bytes;
} RequestBytes;

typedef struct RequestPart {
    PyObject ob_base;

    /** The part name from @c Content-Disposition, a @c str. */
    PyObject* name;

    /** The part's @c Content-Type, a @c str, empty if absent. */
    PyObject* content_type;

    /** A read-only memoryview of the payload, pinning the request. */
    PyObject* data;
} RequestPart;

typedef struct File {
    PyObject ob_base;

    /** The @c int or the object answering @c fileno() it was made from, which keeps a file object
     *  open. */
    PyObject* descriptor;

    /** The range as the C interface reads it. */
    ucall_file_range_t range;
} File;

typedef struct Memory {
    PyObject ob_base;

    /** The buffer the part exports from its owner, held until the part is freed, which keeps the
     *  owner alive and refuses its resizing meanwhile. */
    Py_buffer view;
} Memory;

typedef struct Path {
    PyObject ob_base;

    /** The file beneath the directory, the @c str or @c bytes that @c range views. */
    PyObject* path;

    /** The range as the C interface reads it. */
    ucall_path_range_t range;
} Path;

typedef struct Deferred {
    PyObject ob_base;

    /** The outcome the event loop publishes, at an address outliving the reply call. */
    ucall_outcome_t outcome;

    /** The @c File and @c Memory parts the reply reads until final, a list. */
    PyObject* files;
} Deferred;

/** An open streamed reply: the begin's @c Deferred, whose parts list every append extends, and the
 *  request the begin moved in. */
typedef struct ReplyStream {
    Deferred deferred;

    /** The request the appends read and the end consumes, NULL once ended. */
    ucall_received_http_request_t handle;

    /** The identity of the server that received it, which every verb compares with its own. */
    uint64_t identity;
} ReplyStream;

typedef struct BodyChunks {
    PyObject ob_base;

    /** The request whose body it pulls. */
    Request* request;

    /** The server that received it. */
    Server* server;

    /** The memoryview the last pull yielded, which the next pull releases, or NULL. */
    PyObject* chunk;

    /** The last pull's outcome, which the event loop makes final while an awaited pull waits. */
    ucall_outcome_t outcome;

    /** The bytes the last pull decoded, written with its outcome. */
    ucall_bytes_view_t data;
} BodyChunks;

static char const reply_failed_k[] = "The endpoint handler raised an exception";

/** The content type of a reply, chosen by what the handler returned. */
static char const binary_header_text_k[] = "content-type: application/octet-stream";
static char const text_header_text_k[] = "content-type: text/plain; charset=utf-8";
static char const json_header_text_k[] = "content-type: application/json";

static ucall_bytes_view_t const binary_header_k = {(ucall_byte_t const*)binary_header_text_k,
                                                   sizeof(binary_header_text_k) - 1};
static ucall_bytes_view_t const text_header_k = {(ucall_byte_t const*)text_header_text_k,
                                                 sizeof(text_header_text_k) - 1};
static ucall_bytes_view_t const json_header_k = {(ucall_byte_t const*)json_header_text_k,
                                                 sizeof(json_header_text_k) - 1};

/** Answers @p request with an error and @p message where no Python caller is left to raise to,
 *  clearing it once the reply took it. */
static void reply_failure(ucall_server_t server, ucall_received_http_request_t* request, ucall_http_status_t status,
                          char const* message, size_t length) {
    ucall_outcome_t outcome = {0};
    ucall_server_reply_error_t reply = {server, &outcome, request, status, {(ucall_byte_t const*)message, length}};
    ucall_server_reply_error(&reply);
}

/** Answers @p request with @p body: 0 when sent or its peer left, -1 with an error raised. */
static int reply_content(ucall_server_t server, ucall_received_http_request_t request, ucall_http_status_t status,
                         ucall_bytes_view_t const* headers, size_t headers_count, ucall_bytes_view_t body) {
    ucall_outcome_t outcome = {0};
    ucall_server_reply_content_t reply = {server, &outcome, &request, status, headers, headers_count, body};
    ucall_server_reply_content(&reply);
    return outcome.status == ucall_status_connection_closed_k ? 0 : ucall_py_raise_outcome(&outcome);
}

/**
 *  @brief Serializes a handler's return value: bytes-like as is, @c str as UTF-8, the rest as JSON.
 *  @param[out] body Receives a new reference to a bytes-like object holding the reply body.
 *  @param[out] header Receives the content type line matching the body.
 *  @return 0 on success, -1 with an exception set otherwise.
 */
static int serialize_result(PyObject* result, PyObject** body, ucall_bytes_view_t const** header) {
    if (Py_IS_TYPE(result, FileType) || Py_IS_TYPE(result, PathType)) {
        PyErr_Format(PyExc_TypeError,
                     "a handler returned a %s, which may defer, so send it with Server.reply_vectored " //
                     "and await its Deferred off the polling call",
                     Py_IS_TYPE(result, FileType) ? FileSpec.name : PathSpec.name);
        return -1;
    }
    if (PyBytes_Check(result) || PyByteArray_Check(result) || PyMemoryView_Check(result)) {
        *body = Py_NewRef(result);
        *header = &binary_header_k;
        return 0;
    }
    int const textual = PyUnicode_Check(result);
    *header = textual ? &text_header_k : &json_header_k;
    *body = textual ? PyUnicode_AsUTF8String(result) : ucall_py_json_from_object(result);
    return *body ? 0 : -1;
}

static PyObject* request_new(Server* server, ucall_received_http_request_t handle) {
    Request* const request = PyObject_New(Request, RequestType);
    if (!request) return NULL;
    request->handle = handle;
    request->identity = server->identity;
    request->exports = 0;
    return (PyObject*)request;
}

/** Takes @p self's handle for one reply under its section, so of two racing replies one finds
 *  it gone. */
static ucall_received_http_request_t request_take(Request* self) {
    ucall_py_section_t section;
    ucall_py_section_begin(&section, (PyObject*)self);
    ucall_received_http_request_t const handle = self->handle;
    self->handle = NULL;
    ucall_py_section_end(&section);
    return handle;
}

/** Gives back the handle of a reply that queued nothing, so the request still answers. */
static void request_restore(Request* self, ucall_received_http_request_t handle) {
    ucall_py_section_t section;
    ucall_py_section_begin(&section, (PyObject*)self);
    self->handle = handle;
    ucall_py_section_end(&section);
}

static PyObject* request_raise_replied(void) {
    return ucall_py_raise_status(ucall_status_already_exists_k, "the request was already replied to");
}

/** Answers @p request with an error unless it was replied to or views over its body are alive. */
static void request_fail(Server* server, Request* request, ucall_http_status_t status, char const* message) {
    if (request->exports) return;
    ucall_received_http_request_t handle = request_take(request);
    if (!handle) return;
    reply_failure(server->handle, &handle, status, message, strlen(message));
    if (handle) request_restore(request, handle);
}

/** The request @p object names, refusing any other object and another server's request before
 *  its handle is read. */
static Request* server_request(Server* self, PyObject* object) {
    if (!Py_IS_TYPE(object, RequestType)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name) PyErr_Format(PyExc_TypeError, "'request' must be a ucall.Request, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    Request* const request = (Request*)object;
    if (request->identity == self->identity) return request;
    ucall_py_raise_status(ucall_status_invalid_argument_k, "the request was received by another server");
    return NULL;
}

/** The request @p object names, as @c server_request finds it, refusing one already answered. */
static Request* server_live_request(Server* self, PyObject* object) {
    Request* const request = server_request(self, object);
    if (!request || request->handle) return request;
    ucall_py_raise_status(ucall_status_uninitialized_k, "the request was already replied to");
    return NULL;
}

static int RequestBytes_getbuffer(RequestBytes* self, Py_buffer* view, int flags) {
    static ucall_byte_t const empty_k[1] = {0};
    void* const data = (void*)(self->bytes.data ? self->bytes.data : empty_k);
    if (PyBuffer_FillInfo(view, (PyObject*)self, data, (Py_ssize_t)self->bytes.length, 1, flags) != 0) return -1;
    ++self->request->exports;
    return 0;
}

static void RequestBytes_releasebuffer(RequestBytes* self, [[maybe_unused]] Py_buffer* view) {
    --self->request->exports;
}

static void RequestBytes_dealloc(RequestBytes* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    Py_CLEAR(self->request);
    Py_CLEAR(self->server);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyType_Slot RequestBytes_slots[] = {
    {Py_tp_doc, (void*)"Bytes a request owns, behind a memoryview that refuses the request's reply while alive."},
    {Py_tp_dealloc, (void*)RequestBytes_dealloc},
    {Py_bf_getbuffer, (void*)RequestBytes_getbuffer},
    {Py_bf_releasebuffer, (void*)RequestBytes_releasebuffer},
    {0, NULL},
};

PyType_Spec RequestBytesSpec = {
    .name = "ucall.RequestBytes",
    .basicsize = sizeof(RequestBytes),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = RequestBytes_slots,
};

PyTypeObject* RequestBytesType = NULL;

/** A read-only memoryview of @p bytes inside @p request, counted among its exports while alive. */
static PyObject* request_bytes_view(Server* server, Request* request, ucall_bytes_view_t bytes) {
    RequestBytes* const exporter = PyObject_New(RequestBytes, RequestBytesType);
    if (!exporter) return NULL;
    exporter->request = (Request*)Py_NewRef((PyObject*)request);
    exporter->server = (Server*)Py_NewRef((PyObject*)server);
    exporter->bytes = bytes;
    PyObject* const view = PyMemoryView_FromObject((PyObject*)exporter);
    Py_DECREF(exporter);
    return view;
}

static char const doc_Server_request_verb[] =                             //
    "request_verb(request, /) -> Verb\n"                                  //
    "\n"                                                                  //
    "The `Verb` the request arrived with, never `Verb.ANY`.\n"            //
    "\n"                                                                  //
    "Example:\n"                                                          //
    "  >>> @server.add_http_endpoint(\"/anything\", ucall.Verb.ANY)\n"    //
    "  ... def anything(server: ucall.Server, request: ucall.Request):\n" //
    "  ...     return server.request_verb(request).name";

static PyObject* Server_request_verb(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    return ucall_py_enum_to_object(&ucall_py_verb_enum, ucall_server_request_verb(self->handle, request->handle));
}

static char const doc_Server_request_path[] =                       //
    "request_path(request, /) -> str\n"                             //
    "\n"                                                            //
    "The path as sent, still percent-encoded, without the query.\n" //
    "\n"                                                            //
    "Example:\n"                                                    //
    "  >>> server.request_path(request)\n"                          //
    "  '/files/a%20b'";

static PyObject* Server_request_path(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t path = {0};
    ucall_server_request_path_t extract = {self->handle, &outcome, request->handle, &path};
    ucall_server_request_path(&extract);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return ucall_py_text_to_object(path);
}

static char const doc_Server_request_query[] =                                     //
    "request_query(request, /) -> str\n"                                           //
    "\n"                                                                           //
    "The query after the first `?`, still percent-encoded, or \"\" without one.\n" //
    "\n"                                                                           //
    "Example:\n"                                                                   //
    "  >>> server.request_query(request)\n"                                        //
    "  'q=a+b&page=2'";

static PyObject* Server_request_query(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t query = {0};
    ucall_server_request_query_t extract = {self->handle, &outcome, request->handle, &query};
    ucall_server_request_query(&extract);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return ucall_py_text_to_object(query);
}

static char const doc_Server_request_body[] =                                                  //
    "request_body(request, /) -> memoryview\n"                                                 //
    "\n"                                                                                       //
    "A read-only view of the body without a copy, decoded from chunked framing.\n"             //
    "\n"                                                                                       //
    "While the view is alive the request refuses every reply but one passing this very view\n" //
    "as its body, which the reply releases; a streamed endpoint refuses it, as its body is\n"  //
    "pulled through `request_body_chunks`.\n"                                                  //
    "\n"                                                                                       //
    "Example:\n"                                                                               //
    "  >>> @server.post(\"/echo\")\n"                                                          //
    "  ... def echo(server: ucall.Server, request: ucall.Request):\n"                          //
    "  ...     server.reply_content(request, server.request_body(request))";

static PyObject* Server_request_body(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t body = {0};
    ucall_server_request_body_t extract = {self->handle, &outcome, request->handle, &body};
    ucall_server_request_body(&extract);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return request_bytes_view(self, request, body);
}

/** The shape every named accessor of a request shares. */
typedef void (*request_lookup_t)(ucall_server_t, ucall_outcome_t*, ucall_received_http_request_t, ucall_bytes_view_t,
                                 ucall_bytes_view_t*);

static void lookup_header(ucall_server_t server, ucall_outcome_t* outcome, ucall_received_http_request_t request,
                          ucall_bytes_view_t name, ucall_bytes_view_t* value) {
    ucall_server_request_header_t arguments = {server, outcome, request, name, value};
    ucall_server_request_header(&arguments);
}

static void lookup_query(ucall_server_t server, ucall_outcome_t* outcome, ucall_received_http_request_t request,
                         ucall_bytes_view_t name, ucall_bytes_view_t* value) {
    ucall_server_request_query_parameter_t arguments = {server, outcome, request, name, value};
    ucall_server_request_query_parameter(&arguments);
}

static void lookup_path_parameter(ucall_server_t server, ucall_outcome_t* outcome,
                                  ucall_received_http_request_t request, ucall_bytes_view_t name,
                                  ucall_bytes_view_t* value) {
    ucall_server_request_path_parameter_t arguments = {server, outcome, request, name, value};
    ucall_server_request_path_parameter(&arguments);
}

/** Looks @p name up with @p lookup: 1 when found, 0 when absent, -1 with an error raised. */
static int find_text(request_lookup_t lookup, ucall_server_t server, ucall_received_http_request_t request,
                     ucall_bytes_view_t name, ucall_bytes_view_t* value) {
    ucall_outcome_t outcome = {0};
    lookup(server, &outcome, request, name, value);
    if (outcome.status == ucall_status_not_found_k) return 0;
    return ucall_py_raise_outcome(&outcome) == 0 ? 1 : -1;
}

/** Parses @c request_header and its siblings, taking a request and a name, which differ only in
 *  @p lookup. */
static PyObject* server_request_lookup(Server* self, char const* verb, PyObject* const* values, Py_ssize_t count,
                                       PyObject* names, request_lookup_t lookup) {
    PyObject *object = NULL, *name = NULL;
    ucall_py_argument_t const arguments[] = {{"request", &object}, {"name", &name}};
    if (ucall_py_parse_fast(verb, values, count, names, 2, 2, arguments, 2) != 0) return NULL;
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_bytes_view_t name_view, value = {0};
    if (ucall_py_text_from_object(name, "name", &name_view) != 0) return NULL;
    int const found = find_text(lookup, self->handle, request->handle, name_view, &value);
    if (found < 0) return NULL;
    return found ? ucall_py_text_to_object(value) : Py_NewRef(Py_None);
}

static char const doc_Server_request_header[] =                                       //
    "request_header(request, name, /) -> str | None\n"                                //
    "\n"                                                                              //
    "Looks up a header of the request by its case-insensitive name.\n"                //
    "\n"                                                                              //
    "Args:\n"                                                                         //
    "  request (Request): The request to read.\n"                                     //
    "  name (str | bytes): The header name, such as \"Content-Type\".\n"              //
    "\n"                                                                              //
    "Returns:\n"                                                                      //
    "  str | None: The value as sent, or None when the request has no such header.\n" //
    "\n"                                                                              //
    "Example:\n"                                                                      //
    "  >>> @server.get(\"/agent\")\n"                                                 //
    "  ... def agent(server: ucall.Server, request: ucall.Request):\n"                //
    "  ...     return server.request_header(request, \"user-agent\") or \"unknown\"";

static PyObject* Server_request_header(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_request_lookup(self, "request_header", values, count, names, lookup_header);
}

static char const doc_Server_request_query_parameter[] =                                 //
    "request_query_parameter(request, name, /) -> str | None\n"                          //
    "\n"                                                                                 //
    "Looks up a query parameter of the request by its case-sensitive name.\n"            //
    "\n"                                                                                 //
    "Args:\n"                                                                            //
    "  request (Request): The request to read.\n"                                        //
    "  name (str | bytes): The parameter name.\n"                                        //
    "\n"                                                                                 //
    "Returns:\n"                                                                         //
    "  str | None: The value still percent-encoded, which `urllib.parse.unquote_plus`\n" //
    "    decodes, or None when the query has no such parameter.\n"                       //
    "\n"                                                                                 //
    "Example:\n"                                                                         //
    "  >>> @server.get(\"/search\")\n"                                                   //
    "  ... def search(server: ucall.Server, request: ucall.Request):\n"                  //
    "  ...     return urllib.parse.unquote_plus(server.request_query_parameter(request, \"q\") or \"\")";

static PyObject* Server_request_query_parameter(Server* self, PyObject* const* values, Py_ssize_t count,
                                                PyObject* names) {
    return server_request_lookup(self, "request_query_parameter", values, count, names, lookup_query);
}

static char const doc_Server_request_path_parameter[] =                                    //
    "request_path_parameter(request, name, /) -> str | None\n"                             //
    "\n"                                                                                   //
    "Looks up a placeholder the endpoint's URI template captured.\n"                       //
    "\n"                                                                                   //
    "Args:\n"                                                                              //
    "  request (Request): The request to read.\n"                                          //
    "  name (str | bytes): The placeholder name without braces, \"path\" for `{*path}`.\n" //
    "\n"                                                                                   //
    "Returns:\n"                                                                           //
    "  str | None: The captured text as sent, or None when the template has no such\n"     //
    "    placeholder.\n"                                                                   //
    "\n"                                                                                   //
    "Example:\n"                                                                           //
    "  >>> @server.get(\"/files/{*path}\")\n"                                              //
    "  ... def files(server: ucall.Server, request: ucall.Request):\n"                     //
    "  ...     return server.request_path_parameter(request, \"path\")";

static PyObject* Server_request_path_parameter(Server* self, PyObject* const* values, Py_ssize_t count,
                                               PyObject* names) {
    return server_request_lookup(self, "request_path_parameter", values, count, names, lookup_path_parameter);
}

static char const doc_Server_request_fields[] =                                                     //
    "request_fields(request, /) -> list[tuple[bytes, bytes]]\n"                                     //
    "\n"                                                                                            //
    "Every header field line in arrival order, repeated names apart, as a proxy forwards a head.\n" //
    "\n"                                                                                            //
    "Returns:\n"                                                                                    //
    "  list[tuple[bytes, bytes]]: Each name, lowercased as the parser keeps it, with its value\n"   //
    "    trimmed.\n"                                                                                //
    "\n"                                                                                            //
    "Example:\n"                                                                                    //
    "  >>> [name for name, _ in server.request_fields(request)]\n"                                  //
    "  [b'host', b'accept']";

static PyObject* Server_request_fields(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_outcome_t outcome = {0};
    size_t const count = ucall_server_request_fields_count(self->handle, request->handle);
    PyObject* const fields = PyList_New((Py_ssize_t)count);
    for (size_t index = 0; fields && index != count; ++index) {
        ucall_bytes_view_t name = {0}, value = {0};
        ucall_server_request_field_t extract = {self->handle, &outcome, request->handle, index, &name, &value};
        ucall_server_request_field(&extract);
        PyObject* const field = ucall_py_raise_outcome(&outcome) == 0
                                    ? Py_BuildValue("(y#y#)", (char const*)name.data, (Py_ssize_t)name.length,
                                                    (char const*)value.data, (Py_ssize_t)value.length)
                                    : NULL;
        if (!field) {
            Py_DECREF(fields);
            return NULL;
        }
        PyList_SetItem(fields, (Py_ssize_t)index, field);
    }
    return fields;
}

/** A peer's socket address as Python's @c socket spells one: an address and port pair, an empty
 *  string for AF_UNIX as @c getpeername answers, or None when unknown. */
static PyObject* peer_address_object(ucall_peer_address_t const* address) {
    if (address->family == ucall_address_family_unix_k) return PyUnicode_FromString("");
    if (address->family != ucall_address_family_ipv4_k && address->family != ucall_address_family_ipv6_k)
        Py_RETURN_NONE;
    PyObject* const module = PyImport_ImportModule("ipaddress");
    if (!module) return NULL;
    Py_ssize_t const length = address->family == ucall_address_family_ipv4_k ? 4 : 16;
    PyObject* const ip = PyObject_CallMethod(module, "ip_address", "y#", (char const*)address->bytes, length);
    Py_DECREF(module);
    if (!ip) return NULL;
    return Py_BuildValue("(Ni)", ip, (int)address->port);
}

static char const doc_Server_request_peer[] =                                                              //
    "request_peer(request, /) -> tuple[int, bytes, tuple[ipaddress.IPv4Address | ipaddress.IPv6Address,\n" //
    "    int] | str | None]\n"                                                                             //
    "\n"                                                                                                   //
    "Who sent the request: the index of the interface it arrived on, the peer's 32-byte Noise key,\n"      //
    "zeros on plaintext, and its address: (ipaddress, port), \"\" for AF_UNIX, or None.\n"                 //
    "\n"                                                                                                   //
    "Example:\n"                                                                                           //
    "  >>> interface_index, static_key, address = server.request_peer(request)";

static PyObject* Server_request_peer(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_outcome_t outcome = {0};
    size_t interface_index = 0;
    ucall_noise_key_t static_key = {0};
    ucall_peer_address_t address = {0};
    ucall_server_request_peer_t query = {self->handle,     &outcome,    request->handle,
                                         &interface_index, &static_key, &address};
    ucall_server_request_peer(&query);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    PyObject* const peer = peer_address_object(&address);
    if (!peer) return NULL;
    return Py_BuildValue("(nNN)", (Py_ssize_t)interface_index,
                         PyBytes_FromStringAndSize((char const*)static_key, sizeof(ucall_noise_key_t)), peer);
}

static char const doc_Server_request_path_segments[] =         //
    "request_path_segments(request, /) -> tuple[bytes, ...]\n" //
    "\n"                                                       //
    "The path's components between slashes, as sent.\n"        //
    "\n"                                                       //
    "Example:\n"                                               //
    "  >>> server.request_path_segments(request)\n"            //
    "  (b'files', b'a%20b')";

static PyObject* Server_request_path_segments(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    size_t const count = ucall_server_request_path_segments_count(self->handle, request->handle);
    PyObject* const segments = PyTuple_New((Py_ssize_t)count);
    for (size_t index = 0; segments && index != count; ++index) {
        ucall_outcome_t outcome = {0};
        ucall_bytes_view_t segment = {0};
        ucall_server_request_path_segment_t extract = {self->handle, &outcome, request->handle, index, &segment};
        ucall_server_request_path_segment(&extract);
        PyObject* const bytes = ucall_py_raise_outcome(&outcome) == 0
                                    ? PyBytes_FromStringAndSize((char const*)segment.data, (Py_ssize_t)segment.length)
                                    : NULL;
        if (!bytes) {
            Py_DECREF(segments);
            return NULL;
        }
        PyTuple_SetItem(segments, (Py_ssize_t)index, bytes);
    }
    return segments;
}

static void RequestPart_dealloc(RequestPart* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    Py_CLEAR(self->name);
    Py_CLEAR(self->content_type);
    Py_CLEAR(self->data);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyMemberDef RequestPart_members[] = {
    {"name", Py_T_OBJECT_EX, offsetof(RequestPart, name), Py_READONLY, "The name from Content-Disposition."},
    {"content_type", Py_T_OBJECT_EX, offsetof(RequestPart, content_type), Py_READONLY,
     "The part's Content-Type, empty if absent."},
    {"data", Py_T_OBJECT_EX, offsetof(RequestPart, data), Py_READONLY,
     "A read-only memoryview of the payload, which refuses the request's reply while alive."},
    {NULL, 0, 0, 0, NULL},
};

static char const doc_RequestPart[] =                                                                //
    "One part of a `multipart/form-data` request body, from `Server.request_parts`.\n"               //
    "\n"                                                                                             //
    "`data` views the received bytes without a copy, so the request refuses its reply until every\n" //
    "such view is gone, as it does for views over its body.\n"                                       //
    "\n"                                                                                             //
    "Example:\n"                                                                                     //
    "  >>> @server.post(\"/upload\")\n"                                                              //
    "  ... def upload(server: ucall.Server, request: ucall.Request):\n"                              //
    "  ...     return {part.name: len(part.data) for part in server.request_parts(request)}";

static PyType_Slot RequestPart_slots[] = {
    {Py_tp_doc, (void*)doc_RequestPart},
    {Py_tp_dealloc, (void*)RequestPart_dealloc},
    {Py_tp_members, RequestPart_members},
    {0, NULL},
};

PyType_Spec RequestPartSpec = {
    .name = "ucall.RequestPart",
    .basicsize = sizeof(RequestPart),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = RequestPart_slots,
};

PyTypeObject* RequestPartType = NULL;

static PyObject* request_part_new(Server* server, Request* request, ucall_bytes_view_t name,
                                  ucall_bytes_view_t content_type, ucall_bytes_view_t data) {
    RequestPart* const part = PyObject_New(RequestPart, RequestPartType);
    if (!part) return NULL;
    part->name = ucall_py_text_to_object(name);
    part->content_type = part->name ? ucall_py_text_to_object(content_type) : NULL;
    part->data = part->content_type ? request_bytes_view(server, request, data) : NULL;
    if (part->data) return (PyObject*)part;
    Py_DECREF(part);
    return NULL;
}

static char const doc_Server_request_parts[] =                                                //
    "request_parts(request, /) -> tuple[RequestPart, ...]\n"                                  //
    "\n"                                                                                      //
    "The parts of a multipart/form-data body, each viewing the received bytes, else empty.\n" //
    "\n"                                                                                      //
    "Example:\n"                                                                              //
    "  >>> [part.name for part in server.request_parts(request)]\n"                           //
    "  ['caption', 'image']";

static PyObject* Server_request_parts(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    size_t const count = ucall_server_request_parts_count(self->handle, request->handle);
    PyObject* const parts = PyTuple_New((Py_ssize_t)count);
    for (size_t index = 0; parts && index != count; ++index) {
        ucall_outcome_t outcome = {0};
        ucall_bytes_view_t name = {0}, content_type = {0}, data = {0};
        ucall_server_request_part_t extract = {self->handle,  &outcome, request->handle, index, &name,
                                               &content_type, &data};
        ucall_server_request_part(&extract);
        PyObject* const part = ucall_py_raise_outcome(&outcome) == 0
                                   ? request_part_new(self, request, name, content_type, data)
                                   : NULL;
        if (!part) {
            Py_DECREF(parts);
            return NULL;
        }
        PyTuple_SetItem(parts, (Py_ssize_t)index, part);
    }
    return parts;
}

/**
 *  @brief Claims the reply: refuses a consumed request, releases @p body when it is a view of this
 *      request's own bytes, and refuses while any other view over them would outlive the reply.
 *  @param[out] own Receives the body bytes when @p body was the request's own view, else empty.
 */
static int request_claim_reply(Request* self, PyObject* body, ucall_bytes_view_t* own) {
    own->data = NULL;
    own->length = 0;
    if (!self->handle) {
        request_raise_replied();
        return -1;
    }
    if (body && PyMemoryView_Check(body)) {
        PyObject* const base = PyObject_GetAttrString(body, "obj");
        if (!base) return -1;
        // The view keeps its base alive, so the borrowed pointer stays valid.
        Py_DECREF(base);
        if (Py_IS_TYPE(base, RequestBytesType) && ((RequestBytes*)base)->request == self) {
            // A buffer taken through the view is among its exports, so it goes before `release`.
            Py_buffer view;
            if (PyObject_GetBuffer(body, &view, PyBUF_STRIDED_RO) != 0) return -1;
            int const contiguous = PyBuffer_IsContiguous(&view, 'C');
            if (contiguous) *own = (ucall_bytes_view_t) {(ucall_byte_t const*)view.buf, (size_t)view.len};
            PyBuffer_Release(&view);
            if (!contiguous) {
                PyErr_SetString(PyExc_BufferError, "a strided view of the request body must be copied before replying");
                return -1;
            }
            PyObject* const released = PyObject_CallMethod(body, "release", NULL);
            if (!released) return -1;
            Py_DECREF(released);
        }
    }
    if (self->exports) {
        PyErr_Format(PyExc_BufferError,
                     "%zd views over the request's bytes are alive, and the reply would free them; " //
                     "drop them or copy with bytes() first",
                     self->exports);
        return -1;
    }
    return 0;
}

/** Keeps the request consumed after a reply that took @p handle, which the library then cleared,
 *  and gives it back otherwise, raising every outcome but a sent reply or a peer that left. */
static PyObject* request_finish_reply(Request* self, ucall_received_http_request_t handle, ucall_outcome_t* outcome) {
    if (handle) request_restore(self, handle);
    if (outcome->status == ucall_status_success_k || outcome->status == ucall_status_connection_closed_k)
        Py_RETURN_NONE;
    ucall_py_raise_outcome(outcome);
    return NULL;
}

/** Reads an HTTP status, saturating past its 32-bit field so the library refuses it rather than a
 *  truncated one passing. */
static int http_status_from_object(PyObject* object, ucall_http_status_t* status) {
    size_t value = *status;
    if (ucall_py_size_from_object(object, "status", &value) != 0) return -1;
    *status = value > UINT32_MAX ? UINT32_MAX : (ucall_http_status_t)value;
    return 0;
}

/** Answers @p self with @p body, any bytes-like object or NULL for none, and consumes it. */
static PyObject* request_send(Server* server, Request* self, PyObject* body, ucall_http_status_t status,
                              ucall_bytes_view_t const* headers, size_t headers_count) {
    ucall_bytes_view_t own;
    if (request_claim_reply(self, body, &own) != 0) return NULL;
    Py_buffer buffer = {0};
    if (body && !own.data && PyObject_GetBuffer(body, &buffer, PyBUF_SIMPLE) != 0) return NULL;
    ucall_bytes_view_t const content = own.data ? own : (ucall_bytes_view_t) {buffer.buf, (size_t)buffer.len};
    ucall_received_http_request_t handle = request_take(self);
    if (!handle) {
        if (buffer.obj) PyBuffer_Release(&buffer);
        return request_raise_replied();
    }
    ucall_outcome_t outcome = {0};
    ucall_server_reply_content_t reply = {server->handle, &outcome, &handle, status, headers, headers_count, content};
    ucall_server_reply_content(&reply);
    if (buffer.obj) PyBuffer_Release(&buffer);
    return request_finish_reply(self, handle, &outcome);
}

/** Answers @p self with what a handler returned, serialized by @c serialize_result. */
static int request_send_result(Server* server, Request* self, PyObject* result) {
    PyObject* body = NULL;
    ucall_bytes_view_t const* header = NULL;
    if (serialize_result(result, &body, &header) != 0) return -1;
    PyObject* const sent = request_send(server, self, body, ucall_http_status_ok_k, header, 1);
    Py_DECREF(body);
    Py_XDECREF(sent);
    return sent ? 0 : -1;
}

static char const doc_Server_reply_content[] =                                                     //
    "reply_content(request, body=b\"\", status=200, headers=()) -> None\n"                         //
    "\n"                                                                                           //
    "Answers the request, once, from any thread; a peer that disconnected consumes it silently.\n" //
    "\n"                                                                                           //
    "Args:\n"                                                                                      //
    "  request (Request): The request to answer.\n"                                                //
    "  body (Buffer, optional): Any bytes-like object, copied before the call returns; the\n"      //
    "    request's own `request_body` view passes without a copy and is released by the reply.\n"  //
    "  status (int, optional): The HTTP status. Defaults to 200.\n"                                //
    "  headers (Sequence[str | bytes], optional): \"name: value\" lines; the server adds\n"        //
    "    Content-Length, Date and Server itself.\n"                                                //
    "\n"                                                                                           //
    "Raises:\n"                                                                                    //
    "  BufferError: A view over the request's bytes, other than the one passed, is still alive.\n" //
    "  Error: The request was already answered, with `Status.ALREADY_EXISTS`, or another server\n" //
    "    received it, with `Status.INVALID_ARGUMENT`.\n"                                           //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> @server.post(\"/echo\")\n"                                                              //
    "  ... def echo(server: ucall.Server, request: ucall.Request):\n"                              //
    "  ...     server.reply_content(request, server.request_body(request),\n"                      //
    "  ...                          headers=(\"content-type: application/octet-stream\",))";

static PyObject* Server_reply_content(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *body = NULL, *status = NULL, *headers = NULL;
    ucall_py_argument_t const arguments[] = {{"request", &object},
                                             {"body", &body},
                                             {"status", &status},
                                             {"headers", &headers}};
    if (ucall_py_parse_fast("reply_content", values, count, names, 1, 4, arguments, 4) != 0) return NULL;
    Request* const request = server_request(self, object);
    ucall_http_status_t http_status = ucall_http_status_ok_k;
    if (!request || http_status_from_object(status, &http_status) != 0) return NULL;
    ucall_py_header_lines_t lines;
    if (ucall_py_header_lines_from_object(headers, &lines) != 0) return NULL;
    PyObject* const sent = request_send(self, request, body, http_status, lines.views, lines.count);
    ucall_py_header_lines_release(&lines);
    return sent;
}

static char const doc_Server_reply_error[] =                                     //
    "reply_error(request, status, message) -> None\n"                            //
    "\n"                                                                         //
    "Answers the request with an error status and a plain-text message, once.\n" //
    "\n"                                                                         //
    "Args:\n"                                                                    //
    "  request (Request): The request to answer.\n"                              //
    "  status (int): The HTTP status, 400 or above.\n"                           //
    "  message (str | bytes): The body, sent as text/plain.\n"                   //
    "\n"                                                                         //
    "Raises:\n"                                                                  //
    "  BufferError: A view over the request's bytes is still alive.\n"           //
    "  Error: The request was already answered, with `Status.ALREADY_EXISTS`.\n" //
    "\n"                                                                         //
    "Example:\n"                                                                 //
    "  >>> @server.get(\"/teapot\")\n"                                           //
    "  ... def teapot(server: ucall.Server, request: ucall.Request):\n"          //
    "  ...     server.reply_error(request, 418, \"short and stout\\n\")";

static PyObject* Server_reply_error(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *status = NULL, *message = NULL;
    ucall_py_argument_t const arguments[] = {{"request", &object}, {"status", &status}, {"message", &message}};
    if (ucall_py_parse_fast("reply_error", values, count, names, 1, 3, arguments, 3) != 0) return NULL;
    if (!status || !message) {
        PyErr_SetString(PyExc_TypeError, "reply_error() takes a request, a status and a message");
        return NULL;
    }
    Request* const request = server_request(self, object);
    ucall_http_status_t http_status = 0;
    ucall_bytes_view_t text;
    if (!request || http_status_from_object(status, &http_status) != 0 ||
        ucall_py_text_from_object(message, "message", &text) != 0)
        return NULL;
    ucall_bytes_view_t own;
    if (request_claim_reply(request, NULL, &own) != 0) return NULL;
    ucall_received_http_request_t handle = request_take(request);
    if (!handle) return request_raise_replied();
    ucall_outcome_t outcome = {0};
    ucall_server_reply_error_t reply = {self->handle, &outcome, &handle, http_status, text};
    ucall_server_reply_error(&reply);
    return request_finish_reply(request, handle, &outcome);
}

static char const doc_Server_release[] =                                                       //
    "release(request, /) -> None\n"                                                            //
    "\n"                                                                                       //
    "Answers 500 at once for a request never replied to, rather than at its reply deadline.\n" //
    "\n"                                                                                       //
    "Raises:\n"                                                                                //
    "  BufferError: A view over the request's bytes is still alive.\n"                         //
    "  Error: The request was already answered or moved into a `ReplyStream`, with\n"          //
    "    `Status.UNINITIALIZED`.\n"                                                            //
    "\n"                                                                                       //
    "Example:\n"                                                                               //
    "  >>> server.release(request)";

static PyObject* Server_release(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    ucall_bytes_view_t own;
    if (request_claim_reply(request, NULL, &own) != 0) return NULL;
    ucall_received_http_request_t const handle = request_take(request);
    if (!handle) return request_raise_replied();
    ucall_status_t const released = ucall_server_release(self->handle, handle);
    if (released == ucall_status_success_k || released == ucall_status_connection_closed_k) Py_RETURN_NONE;
    if (released == ucall_status_uninitialized_k) request_restore(request, handle);
    return ucall_py_raise_status(released, "the request could not be released");
}

#pragma endregion Requests

#pragma region Reply Parts

/** Reads a non-negative 64-bit offset or length into @p output, leaving it untouched for NULL. */
static int range_field_from_object(PyObject* object, char const* field, uint64_t* output) {
    if (!object) return 0;
    if (!PyLong_Check(object)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name) PyErr_Format(PyExc_TypeError, "'%s' must be a non-negative int, got %U", field, type_name);
        Py_XDECREF(type_name);
        return -1;
    }
    unsigned long long const value = PyLong_AsUnsignedLongLong(object);
    if (value == (unsigned long long)-1 && PyErr_Occurred()) return -1;
    *output = (uint64_t)value;
    return 0;
}

static char const doc_File[] =                                                                     //
    "File(descriptor, offset=0, length=0)\n"                                                       //
    "\n"                                                                                           //
    "A byte range of a file the caller opened, as one part of `Server.reply_vectored`.\n"          //
    "\n"                                                                                           //
    "The event loop reads it unbuffered after the call returns, so the reply defers, and the\n"    //
    "`Deferred` keeps this part, and through it a file object, alive until it is final. UCall\n"   //
    "never closes the descriptor.\n"                                                               //
    "\n"                                                                                           //
    "Args:\n"                                                                                      //
    "  descriptor (int | HasFileno): A regular file, or an object whose `fileno()` answers one.\n" //
    "    Queuing the part switches the shared open file description to unbuffered, blocking\n"     //
    "    reads: `O_DIRECT` on Linux and FreeBSD, `F_NOCACHE` on macOS; Windows reopens it.\n"      //
    "  offset (int, optional): The range's first byte. Defaults to 0.\n"                           //
    "  length (int, optional): The range's byte count; 0 sends through the end of the file.\n"     //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> part = ucall.File(os.open(\"/srv/videos/intro.mp4\", os.O_RDONLY))";

static PyObject* File_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject *descriptor = NULL, *offset = NULL, *length = NULL;
    ucall_py_argument_t const arguments[] = {{"descriptor", &descriptor}, {"offset", &offset}, {"length", &length}};
    if (ucall_py_parse_tuple("File", positional, keywords, 1, 3, arguments, 3) != 0) return NULL;
    ucall_file_range_t range = {0};
    range.file_descriptor = PyObject_AsFileDescriptor(descriptor);
    if (range.file_descriptor < 0 || range_field_from_object(offset, "offset", &range.offset) != 0 ||
        range_field_from_object(length, "length", &range.length) != 0)
        return NULL;
    File* const self = (File*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0);
    if (!self) return NULL;
    self->descriptor = Py_NewRef(descriptor);
    self->range = range;
    return (PyObject*)self;
}

static void File_dealloc(File* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    Py_CLEAR(self->descriptor);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyMemberDef File_members[] = {
    {"descriptor", Py_T_OBJECT_EX, offsetof(File, descriptor), Py_READONLY, "The descriptor or its file object."},
    {"offset", Py_T_ULONGLONG, offsetof(File, range.offset), Py_READONLY, "The range's first byte."},
    {"length", Py_T_ULONGLONG, offsetof(File, range.length), Py_READONLY, "The range's bytes; 0 runs to the end."},
    {NULL, 0, 0, 0, NULL},
};

static PyType_Slot File_slots[] = {
    {Py_tp_doc, (void*)doc_File},
    {Py_tp_new, (void*)File_new},
    {Py_tp_dealloc, (void*)File_dealloc},
    {Py_tp_members, File_members},
    {0, NULL},
};

PyType_Spec FileSpec = {
    .name = "ucall.File",
    .basicsize = sizeof(File),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = File_slots,
};

PyTypeObject* FileType = NULL;

static char const doc_Path[] =                                                                     //
    "Path(directory, path, offset=0, length=0)\n"                                                  //
    "\n"                                                                                           //
    "A byte range of a file beneath a reply directory, as one part of `reply_vectored`.\n"         //
    "\n"                                                                                           //
    "The event loop opens it unbuffered beneath the directory and closes it once sent, so the\n"   //
    "reply defers. Absolute paths, \"..\" and any resolution leaving the directory are refused.\n" //
    "\n"                                                                                           //
    "Args:\n"                                                                                      //
    "  directory (int): A position in the `reply_directories` of the interface the request\n"      //
    "    arrived on.\n"                                                                            //
    "  path (str | bytes | os.PathLike): The file beneath that directory.\n"                       //
    "  offset (int, optional): The range's first byte. Defaults to 0.\n"                           //
    "  length (int, optional): The range's byte count; 0 sends through the end of the file.\n"     //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> part = ucall.Path(0, \"intro.mp4\", offset=1 << 20)";

static PyObject* Path_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject *directory = NULL, *path = NULL, *offset = NULL, *length = NULL;
    ucall_py_argument_t const arguments[] = {{"directory", &directory},
                                             {"path", &path},
                                             {"offset", &offset},
                                             {"length", &length}};
    if (ucall_py_parse_tuple("Path", positional, keywords, 2, 4, arguments, 4) != 0) return NULL;
    ucall_path_range_t range = {0};
    if (ucall_py_size_from_object(directory, "directory", &range.directory_index) != 0 ||
        range_field_from_object(offset, "offset", &range.offset) != 0 ||
        range_field_from_object(length, "length", &range.length) != 0)
        return NULL;
    PyObject* const name = PyOS_FSPath(path);
    if (!name) return NULL;
    Path* const self = ucall_py_text_from_object(name, "path", &range.relative_path) == 0
                           ? (Path*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0)
                           : NULL;
    if (!self) {
        Py_DECREF(name);
        return NULL;
    }
    self->path = name;
    self->range = range;
    return (PyObject*)self;
}

static void Path_dealloc(Path* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    Py_CLEAR(self->path);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyMemberDef Path_members[] = {
    {"directory", Py_T_PYSSIZET, offsetof(Path, range.directory_index), Py_READONLY,
     "The position of the reply directory."},
    {"path", Py_T_OBJECT_EX, offsetof(Path, path), Py_READONLY, "The file beneath the directory."},
    {"offset", Py_T_ULONGLONG, offsetof(Path, range.offset), Py_READONLY, "The range's first byte."},
    {"length", Py_T_ULONGLONG, offsetof(Path, range.length), Py_READONLY, "The range's bytes; 0 runs to the end."},
    {NULL, 0, 0, 0, NULL},
};

static PyType_Slot Path_slots[] = {
    {Py_tp_doc, (void*)doc_Path},
    {Py_tp_new, (void*)Path_new},
    {Py_tp_dealloc, (void*)Path_dealloc},
    {Py_tp_members, Path_members},
    {0, NULL},
};

PyType_Spec PathSpec = {
    .name = "ucall.Path",
    .basicsize = sizeof(Path),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Path_slots,
};

PyTypeObject* PathType = NULL;

static char const doc_Memory[] =                                                                   //
    "Memory(buffer)\n"                                                                             //
    "\n"                                                                                           //
    "A buffer the event loop sends in place, as one part of `Server.reply_vectored` or\n"          //
    "`Server.reply_append`.\n"                                                                     //
    "\n"                                                                                           //
    "In plaintext the loop sends from the buffer after the call returns, without copying where\n"  //
    "the kernel allows, so the reply defers, and the `Deferred` keeps this part, and through it\n" //
    "the buffer's owner, alive until it is final; the owner cannot resize meanwhile, and its\n"    //
    "bytes must stay unchanged. Under Noise the call copies them to seal.\n"                       //
    "\n"                                                                                           //
    "Args:\n"                                                                                      //
    "  buffer (Buffer): The bytes, such as `bytes`, a `memoryview` or a NumPy array.\n"            //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> part = ucall.Memory(weights)";

static PyObject* Memory_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject* buffer = NULL;
    ucall_py_argument_t const arguments[] = {{"buffer", &buffer}};
    if (ucall_py_parse_tuple("Memory", positional, keywords, 1, 1, arguments, 1) != 0) return NULL;
    Memory* const self = (Memory*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0);
    if (!self) return NULL;
    if (PyObject_GetBuffer(buffer, &self->view, PyBUF_SIMPLE) != 0) {
        self->view.obj = NULL;
        Py_DECREF(self);
        return NULL;
    }
    return (PyObject*)self;
}

static void Memory_dealloc(Memory* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    if (self->view.obj) PyBuffer_Release(&self->view);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyMemberDef Memory_members[] = {
    {"buffer", Py_T_OBJECT_EX, offsetof(Memory, view.obj), Py_READONLY, "The object owning the bytes."},
    {"nbytes", Py_T_PYSSIZET, offsetof(Memory, view.len), Py_READONLY, "The bytes the part sends."},
    {NULL, 0, 0, 0, NULL},
};

static PyType_Slot Memory_slots[] = {
    {Py_tp_doc, (void*)doc_Memory},
    {Py_tp_new, (void*)Memory_new},
    {Py_tp_dealloc, (void*)Memory_dealloc},
    {Py_tp_members, Memory_members},
    {0, NULL},
};

PyType_Spec MemorySpec = {
    .name = "ucall.Memory",
    .basicsize = sizeof(Memory),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Memory_slots,
};

PyTypeObject* MemoryType = NULL;

/** The parts one reply call lays out on the stack, past which it takes them from the heap. */
enum { inline_reply_parts_k = 16 };

/** The parts one reply call reads: the C array, and the buffer of each bytes part. */
typedef struct reply_parts_t {

    /** The tuple of parts, keeping each alive for the call. */
    PyObject* sequence;

    /** One part per entry of @c sequence, @c inline_parts or on the heap. */
    ucall_reply_part_t* parts;

    /** The buffer of each bytes part, its @c obj NULL for the others. */
    Py_buffer* buffers;

    /** Entries filled in @c parts and @c buffers. */
    size_t count;

    /** Memory, file and path parts, which make the reply defer. */
    size_t deferring_count;

    ucall_reply_part_t inline_parts[inline_reply_parts_k];
    Py_buffer inline_buffers[inline_reply_parts_k];
} reply_parts_t;

/** Returns what @c reply_parts_from_object took. */
static void reply_parts_release(reply_parts_t* source) {
    for (size_t index = 0; index != source->count; ++index)
        if (source->buffers[index].obj) PyBuffer_Release(&source->buffers[index]);
    if (source->parts != source->inline_parts) {
        PyMem_Free(source->parts);
        PyMem_Free(source->buffers);
    }
    Py_CLEAR(source->sequence);
}

/** Lays out @p object, a sequence of bytes-like objects, @c File and @c Path parts, as C parts. */
static int reply_parts_from_object(PyObject* object, reply_parts_t* source) {
    source->parts = source->inline_parts;
    source->buffers = source->inline_buffers;
    source->count = source->deferring_count = 0;
    // A snapshot, so a list mutated meanwhile, even by a part's buffer export, cannot free a part.
    source->sequence = PySequence_Tuple(object);
    if (!source->sequence) return -1;
    size_t const count = (size_t)PyTuple_Size(source->sequence);
    if (count > inline_reply_parts_k) {
        source->parts = PyMem_Calloc(count, sizeof(ucall_reply_part_t));
        source->buffers = PyMem_Calloc(count, sizeof(Py_buffer));
        if (!source->parts || !source->buffers) {
            PyErr_NoMemory();
            reply_parts_release(source);
            return -1;
        }
    }
    for (; source->count != count; ++source->count) {
        PyObject* const item = PyTuple_GetItem(source->sequence, (Py_ssize_t)source->count);
        ucall_reply_part_t* const part = &source->parts[source->count];
        Py_buffer* const buffer = &source->buffers[source->count];
        buffer->obj = NULL;
        if (Py_IS_TYPE(item, FileType)) {
            part->kind = ucall_reply_part_file_k;
            part->data.file = ((File*)item)->range;
            ++source->deferring_count;
        }
        else if (Py_IS_TYPE(item, PathType)) {
            part->kind = ucall_reply_part_path_k;
            part->data.path = ((Path*)item)->range;
            ++source->deferring_count;
        }
        else if (Py_IS_TYPE(item, MemoryType)) {
            Py_buffer const* const view = &((Memory*)item)->view;
            part->kind = ucall_reply_part_memory_k;
            part->data.memory = (ucall_bytes_view_t) {view->buf, (size_t)view->len};
            ++source->deferring_count;
        }
        else if (PyObject_GetBuffer(item, buffer, PyBUF_SIMPLE) == 0) {
            part->kind = ucall_reply_part_bytes_k;
            part->data.bytes = (ucall_bytes_view_t) {buffer->buf, (size_t)buffer->len};
        }
        else {
            buffer->obj = NULL;
            reply_parts_release(source);
            return -1;
        }
    }
    return 0;
}

/** Appends every @c File and @c Memory part of @p source to @p files, which keeps them until the
 *  reply is final. */
static int reply_parts_keep_files(reply_parts_t const* source, PyObject* files) {
    for (Py_ssize_t index = 0; index != (Py_ssize_t)source->count; ++index) {
        PyObject* const item = PyTuple_GetItem(source->sequence, index);
        bool const kept = Py_IS_TYPE(item, FileType) || Py_IS_TYPE(item, MemoryType);
        if (kept && PyList_Append(files, item) != 0) return -1;
    }
    return 0;
}

#pragma endregion Reply Parts

#pragma region Deferred Replies

/** A @c Deferred keeping @p files, its outcome final until a reply call takes its address. */
static Deferred* deferred_new(PyObject* files) {
    Deferred* const deferred = PyObject_New(Deferred, DeferredType);
    if (!deferred) return NULL;
    deferred->outcome = (ucall_outcome_t) {0};
    deferred->files = Py_NewRef(files);
    return deferred;
}

static void Deferred_dealloc(Deferred* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    // The event loop writes the outcome and reads the files until final, so both outlive that.
    Py_BEGIN_ALLOW_THREADS;
    ucall_outcome_wait(&self->outcome);
    Py_END_ALLOW_THREADS;
    Py_CLEAR(self->files);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static char const doc_Deferred_status[] =                                      //
    "The reply's outcome, read without waiting.\n"                             //
    "\n"                                                                       //
    "`Status.DEFERRED` while parts still send, then the final one.\n"          //
    "\n"                                                                       //
    "Example:\n"                                                               //
    "  >>> deferred.status in [ucall.Status.DEFERRED, ucall.Status.SUCCESS]\n" //
    "  True";

static PyObject* Deferred_status(Deferred* self, [[maybe_unused]] void* closure) {
    return ucall_py_enum_to_object(&ucall_py_status_enum, (long)ucall_outcome_status(&self->outcome));
}

static char const doc_Deferred_wait[] =                                                          //
    "wait() -> None\n"                                                                           //
    "\n"                                                                                         //
    "Blocks until every part is sent, without the interpreter lock.\n"                           //
    "\n"                                                                                         //
    "Raises:\n"                                                                                  //
    "  Error: The reply failed, such as `Status.NOT_FOUND` for a missing file, which answered\n" //
    "    404, or `Status.CONNECTION_CLOSED` for a peer that left.\n"                             //
    "\n"                                                                                         //
    "Example:\n"                                                                                 //
    "  >>> deferred.wait()";

static PyObject* Deferred_wait(Deferred* self, [[maybe_unused]] PyObject* unused) {
    Py_BEGIN_ALLOW_THREADS;
    ucall_outcome_wait(&self->outcome);
    Py_END_ALLOW_THREADS;
    if (ucall_py_raise_outcome(&self->outcome) != 0) return NULL;
    Py_RETURN_NONE;
}

/** Whether a deferred reply still sends, read without waiting. */
static PyObject* deferred_pending(Deferred* self, [[maybe_unused]] PyObject* unused) {
    return PyBool_FromLong(ucall_outcome_status(&self->outcome) == ucall_status_deferred_k);
}

static PyMethodDef deferred_pending_method = {"pending", (PyCFunction)deferred_pending, METH_NOARGS, NULL};

/** The coroutine @c ucall._until_final makes of @p pending and @p finish, bound methods of one
 *  owner: it polls @p pending once per loop turn, so no thread waits on the library. */
PyObject* ucall_py_until_final(PyObject* pending, PyObject* finish) {
    PyObject* const package = PyImport_ImportModule("ucall");
    PyObject* const coroutine = package ? PyObject_CallMethod(package, "_until_final", "OO", pending, finish) : NULL;
    Py_XDECREF(package);
    return coroutine;
}

/** @c await @c deferred polls the outcome between the running loop's other tasks, then raises as
 *  @c wait does. */
static PyObject* Deferred_await(Deferred* self) {
    PyObject* const pending = PyCFunction_New(&deferred_pending_method, (PyObject*)self);
    PyObject* const wait = pending ? PyObject_GetAttrString((PyObject*)self, "wait") : NULL;
    PyObject* const coroutine = wait ? ucall_py_until_final(pending, wait) : NULL;
    PyObject* const awaiting = coroutine ? PyObject_CallMethod(coroutine, "__await__", NULL) : NULL;
    Py_XDECREF(coroutine);
    Py_XDECREF(wait);
    Py_XDECREF(pending);
    return awaiting;
}

static PyGetSetDef Deferred_getset[] = {
    {"status", (getter)Deferred_status, NULL, doc_Deferred_status, NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyMethodDef Deferred_methods[] = {
    {"wait", (PyCFunction)Deferred_wait, METH_NOARGS, doc_Deferred_wait},
    {NULL, NULL, 0, NULL},
};

static char const doc_Deferred[] =                                                                      //
    "A reply's outcome, from `Server.reply_vectored` or `Server.reply_begin`.\n"                        //
    "\n"                                                                                                //
    "It keeps the `Memory` and `File` parts the loop reads alive until the outcome is final.\n"         //
    "`await` it in a coroutine running between polling rounds, or call `wait()` off the polling\n"      //
    "thread; released unfinished, it waits, so never drop a pending one inside a handler.\n"            //
    "\n"                                                                                                //
    "Example:\n"                                                                                        //
    "  >>> sent = server.reply_vectored(request, [b\"--frame\\r\\n\", ucall.Path(0, \"intro.mp4\")])\n" //
    "  >>> await sent  # or, off the polling thread: sent.wait()";

static PyType_Slot Deferred_slots[] = {
    {Py_tp_doc, (void*)doc_Deferred},  {Py_tp_dealloc, (void*)Deferred_dealloc}, {Py_am_await, (void*)Deferred_await},
    {Py_tp_methods, Deferred_methods}, {Py_tp_getset, Deferred_getset},          {0, NULL},
};

PyType_Spec DeferredSpec = {
    .name = "ucall.Deferred",
    .basicsize = sizeof(Deferred),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = Deferred_slots,
};

PyTypeObject* DeferredType = NULL;

static char const doc_ReplyStream[] =                                                                  //
    "An open streamed reply, from `Server.reply_begin`, holding the request the begin moved in.\n"     //
    "\n"                                                                                               //
    "`Server.reply_append` borrows it and `Server.reply_end` consumes it. Its `status`, `wait()`\n"    //
    "and `await` read the stream's outcome as a `Deferred`'s do, final once the last part is sent\n"   //
    "after `reply_end`, or once a cut, the reply deadline or a stop ended it; it keeps the appended\n" //
    "`Memory` and `File` parts alive until then.\n"                                                    //
    "\n"                                                                                               //
    "Example:\n"                                                                                       //
    "  >>> stream = server.reply_begin(request, headers=(\"content-type: text/event-stream\",))\n"     //
    "  >>> server.reply_append(stream, [b\"data: 1\\n\\n\"])\n"                                        //
    "  >>> server.reply_end(stream)\n"                                                                 //
    "  >>> await stream  # or, off the polling thread: stream.wait()";

static PyType_Slot ReplyStream_slots[] = {
    {Py_tp_doc, (void*)doc_ReplyStream}, {Py_tp_dealloc, (void*)Deferred_dealloc}, {Py_am_await, (void*)Deferred_await},
    {Py_tp_methods, Deferred_methods},   {Py_tp_getset, Deferred_getset},          {0, NULL},
};

PyType_Spec ReplyStreamSpec = {
    .name = "ucall.ReplyStream",
    .basicsize = sizeof(ReplyStream),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = ReplyStream_slots,
};

PyTypeObject* ReplyStreamType = NULL;

#pragma endregion Deferred Replies

#pragma region Vectored Replies

/** Hands @p deferred back once its reply took @p handle, or raises the refusal that queued
 *  nothing, giving the handle back, or the answer its loop already sent past the deadline. */
static PyObject* request_defer_reply(Request* self, ucall_received_http_request_t handle, Deferred* deferred) {
    if (handle) request_restore(self, handle);
    else if (ucall_outcome_status(&deferred->outcome) != ucall_status_already_exists_k)
        return Py_NewRef((PyObject*)deferred);
    ucall_py_raise_outcome(&deferred->outcome);
    return NULL;
}

/** The request a reply verb answers with @p status, refusing one it may not answer yet. */
static Request* server_reply_head(Server* self, PyObject* object, PyObject* status, ucall_http_status_t* http_status) {
    Request* const request = server_request(self, object);
    ucall_bytes_view_t own;
    if (!request || http_status_from_object(status, http_status) != 0 || request_claim_reply(request, NULL, &own) != 0)
        return NULL;
    return request;
}

static char const doc_Server_reply_vectored[] =                                                         //
    "reply_vectored(request, parts, status=200, headers=()) -> Deferred\n"                              //
    "\n"                                                                                                //
    "Answers the request, once, with `parts` concatenated into the body.\n"                             //
    "\n"                                                                                                //
    "Bytes-like parts are copied before the call returns, and the reply is then final. A `Memory`\n"    //
    "part is sent in place afterwards, and its reply defers until the kernel let go of it. A `File`\n"  //
    "or `Path` part is read by the event loop afterwards, sized first so Content-Length is\n"           //
    "measured, and its reply defers: one failing before the head replaces the reply with 404 or\n"      //
    "416, and one failing after it resets the connection.\n"                                            //
    "\n"                                                                                                //
    "Args:\n"                                                                                           //
    "  request (Request): The request to answer.\n"                                                     //
    "  parts (Sequence[Buffer | Memory | File | Path]): The body, in order.\n"                          //
    "  status (int, optional): The HTTP status. Defaults to 200.\n"                                     //
    "  headers (Sequence[str | bytes], optional): \"name: value\" lines; the server adds\n"             //
    "    Content-Length, Date and Server itself.\n"                                                     //
    "\n"                                                                                                //
    "Returns:\n"                                                                                        //
    "  Deferred: The reply's outcome, final at once for bytes alone, which keeps the `Memory` and\n"    //
    "    `File` parts alive until it is final.\n"                                                       //
    "\n"                                                                                                //
    "Raises:\n"                                                                                         //
    "  BufferError: A view over the request's bytes is still alive.\n"                                  //
    "  Error: A refused part, such as a socket for a file, or a request already\n"                      //
    "    answered, with `Status.ALREADY_EXISTS`.\n"                                                     //
    "\n"                                                                                                //
    "Example:\n"                                                                                        //
    "  >>> sent = server.reply_vectored(request, [b\"--frame\\r\\n\", ucall.Path(0, \"intro.mp4\")])\n" //
    "  >>> await sent  # or, off the polling thread: sent.wait()";

static PyObject* Server_reply_vectored(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *parts = NULL, *status = NULL, *headers = NULL;
    ucall_py_argument_t const arguments[] = {{"request", &object},
                                             {"parts", &parts},
                                             {"status", &status},
                                             {"headers", &headers}};
    if (ucall_py_parse_fast("reply_vectored", values, count, names, 2, 4, arguments, 4) != 0) return NULL;
    ucall_http_status_t http_status = ucall_http_status_ok_k;
    Request* const request = server_reply_head(self, object, status, &http_status);
    if (!request) return NULL;
    ucall_py_header_lines_t lines;
    if (ucall_py_header_lines_from_object(headers, &lines) != 0) return NULL;
    reply_parts_t source;
    if (reply_parts_from_object(parts, &source) != 0) {
        ucall_py_header_lines_release(&lines);
        return NULL;
    }
    PyObject* const files = PyList_New(0);
    Deferred* const deferred = files && reply_parts_keep_files(&source, files) == 0 ? deferred_new(files) : NULL;
    Py_XDECREF(files);
    PyObject* answer = NULL;
    ucall_received_http_request_t handle = deferred ? request_take(request) : NULL;
    if (handle) {
        ucall_server_reply_vectored_t reply = {
            self->handle, &deferred->outcome, &handle,      http_status,
            lines.views,  lines.count,        source.parts, source.count,
        };
        ucall_server_reply_vectored(&reply);
        answer = request_defer_reply(request, handle, deferred);
    }
    else if (deferred) request_raise_replied();
    reply_parts_release(&source);
    ucall_py_header_lines_release(&lines);
    Py_XDECREF((PyObject*)deferred);
    return answer;
}

static char const doc_Server_reply_begin[] =                                                        //
    "reply_begin(request, status=200, headers=()) -> ReplyStream\n"                                 //
    "\n"                                                                                            //
    "Answers the request with a body sent in parts, emitting the status line and headers now.\n"    //
    "\n"                                                                                            //
    "The body is chunked for HTTP/1.1 peers, unless `headers` declare Content-Length, which the\n"  //
    "parts must then sum to. The request moves into the returned stream, on which `reply_append`\n" //
    "queues the parts and `reply_end` completes it.\n"                                              //
    "\n"                                                                                            //
    "Args:\n"                                                                                       //
    "  request (Request): The request to answer.\n"                                                 //
    "  status (int, optional): The HTTP status. Defaults to 200.\n"                                 //
    "  headers (Sequence[str | bytes], optional): \"name: value\" lines.\n"                         //
    "\n"                                                                                            //
    "Returns:\n"                                                                                    //
    "  ReplyStream: The open stream, final once its last part is sent after `reply_end`, or once\n" //
    "    a cut, the reply deadline or a stop ended it.\n"                                           //
    "\n"                                                                                            //
    "Raises:\n"                                                                                     //
    "  BufferError: A view over the request's bytes is still alive.\n"                              //
    "  Error: A malformed header, which leaves the request for another reply, a peer that left,\n"  //
    "    which consumes it, or a request already answered, with `Status.ALREADY_EXISTS`.\n"         //
    "\n"                                                                                            //
    "Example:\n"                                                                                    //
    "  >>> stream = server.reply_begin(request, headers=(\"content-type: text/event-stream\",))\n"  //
    "  >>> server.reply_append(stream, [b\"data: 1\\n\\n\"])\n"                                     //
    "  >>> server.reply_end(stream)\n"                                                              //
    "  >>> await stream";

static PyObject* Server_reply_begin(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *status = NULL, *headers = NULL;
    ucall_py_argument_t const arguments[] = {{"request", &object}, {"status", &status}, {"headers", &headers}};
    if (ucall_py_parse_fast("reply_begin", values, count, names, 1, 3, arguments, 3) != 0) return NULL;
    ucall_http_status_t http_status = ucall_http_status_ok_k;
    Request* const request = server_reply_head(self, object, status, &http_status);
    if (!request) return NULL;
    ucall_py_header_lines_t lines;
    if (ucall_py_header_lines_from_object(headers, &lines) != 0) return NULL;
    PyObject* const files = PyList_New(0);
    ReplyStream* const stream = files ? PyObject_New(ReplyStream, ReplyStreamType) : NULL;
    if (stream) {
        stream->deferred.outcome = (ucall_outcome_t) {0};
        stream->deferred.files = Py_NewRef(files);
        stream->handle = NULL;
        stream->identity = self->identity;
    }
    Py_XDECREF(files);
    ucall_received_http_request_t handle = stream ? request_take(request) : NULL;
    PyObject* answer = NULL;
    if (handle) {
        ucall_server_reply_begin_t begin = {
            self->handle, &stream->deferred.outcome, &handle, http_status, lines.views, lines.count,
        };
        ucall_server_reply_begin(&begin);
        ucall_status_t const begun = ucall_outcome_status(&stream->deferred.outcome);
        if (begun == ucall_status_success_k || begun == ucall_status_deferred_k) {
            stream->handle = handle;
            answer = Py_NewRef((PyObject*)stream);
        }
        else {
            // A stream its loop cut before this read still holds the request, so it ends here.
            ucall_server_reply_end_t end = {self->handle, &handle};
            if (handle && (begun == ucall_status_connection_closed_k || begun == ucall_status_timeout_k))
                ucall_server_reply_end(&end);
            if (handle) request_restore(request, handle);
            ucall_py_raise_outcome(&stream->deferred.outcome);
        }
    }
    else if (stream) request_raise_replied();
    ucall_py_header_lines_release(&lines);
    Py_XDECREF((PyObject*)stream);
    return answer;
}

/** The stream @p object names, refusing any other object, another server's stream and an ended
 *  one before its handle is read. */
static ReplyStream* server_stream(Server* self, PyObject* object) {
    if (!Py_IS_TYPE(object, ReplyStreamType)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name) PyErr_Format(PyExc_TypeError, "'stream' must be a ucall.ReplyStream, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    ReplyStream* const stream = (ReplyStream*)object;
    if (stream->identity != self->identity)
        ucall_py_raise_status(ucall_status_invalid_argument_k, "the stream was opened by another server");
    else if (!stream->handle) ucall_py_raise_status(ucall_status_uninitialized_k, "the stream already ended");
    else return stream;
    return NULL;
}

static char const doc_Server_reply_append[] =                                                        //
    "reply_append(stream, parts, /) -> None\n"                                                       //
    "\n"                                                                                             //
    "Queues `parts` on a stream `reply_begin` opened, after the ones before, all of them or none.\n" //
    "\n"                                                                                             //
    "Bytes-like parts are copied before the call returns; `Memory` and `File` parts stay alive\n"    //
    "with the stream until it is final.\n"                                                           //
    "\n"                                                                                             //
    "Args:\n"                                                                                        //
    "  stream (ReplyStream): The stream `reply_begin` opened.\n"                                     //
    "  parts (Sequence[Buffer | Memory | File | Path]): The next parts of the body.\n"               //
    "\n"                                                                                             //
    "Raises:\n"                                                                                      //
    "  Error: `Status.WOULD_BLOCK` while the peer lags, to retry once it caught up, or\n"            //
    "    `Status.CONNECTION_CLOSED` once it left; nothing was queued either way.\n"                  //
    "\n"                                                                                             //
    "Example:\n"                                                                                     //
    "  >>> server.reply_append(stream, [b\"data: \", payload, b\"\\n\\n\"])";

static PyObject* Server_reply_append(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *parts = NULL;
    ucall_py_argument_t const arguments[] = {{"stream", &object}, {"parts", &parts}};
    if (ucall_py_parse_fast("reply_append", values, count, names, 2, 2, arguments, 2) != 0) return NULL;
    ReplyStream* const stream = server_stream(self, object);
    reply_parts_t source;
    if (!stream || reply_parts_from_object(parts, &source) != 0) return NULL;
    // Kept before the call, as a refused append queues nothing and extra references are harmless.
    int appended = source.deferring_count ? reply_parts_keep_files(&source, stream->deferred.files) : 0;
    if (appended == 0) {
        ucall_outcome_t outcome = {0};
        ucall_server_reply_append_t append = {self->handle, &outcome, stream->handle, source.parts, source.count};
        ucall_server_reply_append(&append);
        appended = ucall_py_raise_outcome(&outcome);
    }
    reply_parts_release(&source);
    if (appended != 0) return NULL;
    Py_RETURN_NONE;
}

static char const doc_Server_reply_end[] =                                                   //
    "reply_end(stream, /) -> None\n"                                                         //
    "\n"                                                                                     //
    "Completes a stream `reply_begin` opened, consuming it whatever happens.\n"              //
    "\n"                                                                                     //
    "The stream turns final once the last part is sent.\n"                                   //
    "\n"                                                                                     //
    "Raises:\n"                                                                              //
    "  Error: The parts fell short of a declared Content-Length, with `Status.MALFORMED`,\n" //
    "    or the stream already ended, with `Status.UNINITIALIZED`.\n"                        //
    "\n"                                                                                     //
    "Example:\n"                                                                             //
    "  >>> server.reply_end(stream)";

static PyObject* Server_reply_end(Server* self, PyObject* object) {
    ReplyStream* const stream = server_stream(self, object);
    if (!stream) return NULL;
    ucall_py_section_t section;
    ucall_py_section_begin(&section, object);
    ucall_server_reply_end_t end = {self->handle, &stream->handle};
    ucall_status_t const ended = stream->handle ? ucall_server_reply_end(&end) : ucall_status_uninitialized_k;
    ucall_py_section_end(&section);
    if (ended == ucall_status_success_k || ended == ucall_status_connection_closed_k) Py_RETURN_NONE;
    return ucall_py_raise_status(ended, "the streamed reply could not end");
}

#pragma endregion Vectored Replies

#pragma region Body Chunks

/** Releases the chunk the last pull yielded, so a view of it the caller kept reads nothing. */
static int body_chunks_release(BodyChunks* self) {
    PyObject* const chunk = self->chunk;
    if (!chunk) return 0;
    self->chunk = NULL;
    PyObject* const released = PyObject_CallMethod(chunk, "release", NULL);
    Py_DECREF(chunk);
    Py_XDECREF(released);
    return released ? 0 : -1;
}

/** Starts the next pull into the iterator's outcome: 0 once started, -1 with an exception set. */
static int body_chunks_pull(BodyChunks* self) {
    Request* const request = self->request;
    if (ucall_outcome_status(&self->outcome) == ucall_status_deferred_k) {
        PyErr_SetString(PyExc_RuntimeError, "the previous pull of this body is still waiting");
        return -1;
    }
    if (body_chunks_release(self) != 0 || !server_live_request(self->server, (PyObject*)request)) return -1;
    if (request->exports) {
        PyErr_Format(PyExc_BufferError,
                     "%zd views over the request's bytes are alive, and the next pull would free them; " //
                     "drop them or copy with bytes() first",
                     request->exports);
        return -1;
    }
    self->outcome = (ucall_outcome_t) {0};
    self->data = (ucall_bytes_view_t) {0};
    ucall_server_request_body_chunk_t pull = {self->server->handle, &self->outcome, request->handle, &self->data};
    ucall_server_request_body_chunk(&pull);
    return 0;
}

/** The chunk a final pull decoded, or NULL with an exception set or, at the body's end, without. */
static PyObject* body_chunks_yield(BodyChunks* self) {
    if (ucall_py_raise_outcome(&self->outcome) != 0 || !self->data.length) return NULL;
    self->chunk = request_bytes_view(self->server, self->request, self->data);
    return Py_XNewRef(self->chunk);
}

static PyObject* BodyChunks_next(BodyChunks* self) {
    if (body_chunks_pull(self) != 0) return NULL;
    if (ucall_outcome_status(&self->outcome) == ucall_status_deferred_k) {
        Py_BEGIN_ALLOW_THREADS;
        ucall_outcome_wait(&self->outcome);
        Py_END_ALLOW_THREADS;
    }
    return body_chunks_yield(self);
}

/** The chunk of a final pull for @c async @c for, which ends on @c StopAsyncIteration. */
static PyObject* body_chunks_yield_async(BodyChunks* self) {
    PyObject* const chunk = body_chunks_yield(self);
    if (!chunk && !PyErr_Occurred()) PyErr_SetNone(PyExc_StopAsyncIteration);
    return chunk;
}

/** Whether a pull still waits for its chunk, read without waiting. */
static PyObject* body_chunks_pending(BodyChunks* self, [[maybe_unused]] PyObject* unused) {
    return PyBool_FromLong(ucall_outcome_status(&self->outcome) == ucall_status_deferred_k);
}

/** The chunk of a pull @c body_chunks_pending reported final. */
static PyObject* body_chunks_finish(BodyChunks* self, [[maybe_unused]] PyObject* unused) {
    return body_chunks_yield_async(self);
}

static PyMethodDef body_chunks_pending_method = {"pending", (PyCFunction)body_chunks_pending, METH_NOARGS, NULL};
static PyMethodDef body_chunks_finish_method = {"finish", (PyCFunction)body_chunks_finish, METH_NOARGS, NULL};

/** A future the running loop resolves at once to a final pull's chunk, or to its exception. */
static PyObject* body_chunks_resolved(BodyChunks* self, PyObject* loop) {
    PyObject* const future = PyObject_CallMethod(loop, "create_future", NULL);
    if (!future) return NULL;
    PyObject* const chunk = body_chunks_yield_async(self);
    PyObject* const raised = chunk ? NULL : PyErr_GetRaisedException();
    PyObject* const set = PyObject_CallMethod(future, chunk ? "set_result" : "set_exception", "O",
                                              chunk ? chunk : raised);
    Py_XDECREF(chunk);
    Py_XDECREF(raised);
    if (!set) {
        Py_DECREF(future);
        return NULL;
    }
    Py_DECREF(set);
    return future;
}

/** @c async @c for pulls as @c next does, polling a deferred pull between the running loop's other
 *  tasks. */
static PyObject* BodyChunks_anext(BodyChunks* self) {
    PyObject* const asyncio = PyImport_ImportModule("asyncio");
    PyObject* const loop = asyncio ? PyObject_CallMethod(asyncio, "get_running_loop", NULL) : NULL;
    PyObject* future = NULL;
    if (loop && body_chunks_pull(self) == 0) {
        if (ucall_outcome_status(&self->outcome) != ucall_status_deferred_k) future = body_chunks_resolved(self, loop);
        else {
            PyObject* const pending = PyCFunction_New(&body_chunks_pending_method, (PyObject*)self);
            PyObject* const finish = pending ? PyCFunction_New(&body_chunks_finish_method, (PyObject*)self) : NULL;
            future = finish ? ucall_py_until_final(pending, finish) : NULL;
            Py_XDECREF(finish);
            Py_XDECREF(pending);
        }
    }
    Py_XDECREF(loop);
    Py_XDECREF(asyncio);
    return future;
}

static void BodyChunks_dealloc(BodyChunks* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    // The event loop writes the outcome and the data of a deferred pull until final.
    Py_BEGIN_ALLOW_THREADS;
    ucall_outcome_wait(&self->outcome);
    Py_END_ALLOW_THREADS;
    // Releasing may run while an exception unwinds past the iterator, which must survive it.
    PyObject* const pending = PyErr_GetRaisedException();
    if (body_chunks_release(self) != 0) PyErr_Clear();
    PyErr_SetRaisedException(pending);
    Py_CLEAR(self->request);
    Py_CLEAR(self->server);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static char const doc_BodyChunks[] =                                                                 //
    "The iterator `Server.request_body_chunks` returns, yielding memoryviews of the body.\n"         //
    "\n"                                                                                             //
    "`async for` returns a chunk already decoded at once and polls for one still arriving between\n" //
    "the running loop's other tasks; `for` waits on the calling thread.\n"                           //
    "\n"                                                                                             //
    "Example:\n"                                                                                     //
    "  >>> async for chunk in server.request_body_chunks(request):\n"                                //
    "  ...     digest.update(chunk)";

static PyType_Slot BodyChunks_slots[] = {
    {Py_tp_doc, (void*)doc_BodyChunks},
    {Py_tp_dealloc, (void*)BodyChunks_dealloc},
    {Py_am_aiter, (void*)PyObject_SelfIter},
    {Py_am_anext, (void*)BodyChunks_anext},
    {Py_tp_iter, (void*)PyObject_SelfIter},
    {Py_tp_iternext, (void*)BodyChunks_next},
    {0, NULL},
};

PyType_Spec BodyChunksSpec = {
    .name = "ucall.BodyChunks",
    .basicsize = sizeof(BodyChunks),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = BodyChunks_slots,
};

PyTypeObject* BodyChunksType = NULL;

static char const doc_Server_request_body_chunks[] =                                                //
    "request_body_chunks(request, /) -> BodyChunks\n"                                               //
    "\n"                                                                                            //
    "Iterates the request body as it arrives, each chunk the bytes decoded since the last pull.\n"  //
    "\n"                                                                                            //
    "Each chunk is a read-only memoryview valid until the next pull, which releases it. `async\n"   //
    "for` awaits each pull through the running loop, and `for` waits without the interpreter\n"     //
    "lock. On a buffered endpoint the first chunk is the whole body.\n"                             //
    "\n"                                                                                            //
    "Returns:\n"                                                                                    //
    "  BodyChunks: The iterator, ending once the body did.\n"                                       //
    "\n"                                                                                            //
    "Raises:\n"                                                                                     //
    "  BufferError: From a pull, while a view derived from the last chunk is still alive.\n"        //
    "  Error: From a pull, `Status.CONNECTION_CLOSED` or `Status.MALFORMED` for a body cut short\n" //
    "    or badly framed, or `Status.WOULD_BLOCK` inside a handler with nothing decoded.\n"         //
    "\n"                                                                                            //
    "Example:\n"                                                                                    //
    "  >>> async for chunk in server.request_body_chunks(request):\n"                               //
    "  ...     digest.update(chunk)";

static PyObject* Server_request_body_chunks(Server* self, PyObject* object) {
    Request* const request = server_live_request(self, object);
    if (!request) return NULL;
    BodyChunks* const chunks = PyObject_New(BodyChunks, BodyChunksType);
    if (!chunks) return NULL;
    chunks->request = (Request*)Py_NewRef((PyObject*)request);
    chunks->server = (Server*)Py_NewRef((PyObject*)self);
    chunks->chunk = NULL;
    chunks->outcome = (ucall_outcome_t) {0};
    chunks->data = (ucall_bytes_view_t) {0};
    return (PyObject*)chunks;
}

#pragma endregion Body Chunks

#pragma region Request Type

static void Request_dealloc(Request* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static char const doc_Request[] =                                                                    //
    "One received HTTP request: a handle the `Server` verbs read and answer.\n"                      //
    "\n"                                                                                             //
    "A handler taking `(server, request)`, the second annotated `Request`, receives it on the\n"     //
    "polling thread, and may keep it anywhere to answer later from any thread, once. Every verb\n"   //
    "checks that its server received the request first. Dropping one does nothing: its event loop\n" //
    "answers it 504 once the server's `reply_timeout_microseconds` passed, and the server's stop\n"  //
    "answers every one still held. A dropped request then holds its slot until the server is\n"      //
    "freed, and a loop holding too many answers new requests 503.\n"                                 //
    "\n"                                                                                             //
    "Example:\n"                                                                                     //
    "  >>> @server.put(\"/echo/{name}\")\n"                                                          //
    "  ... def echo(server: ucall.Server, request: ucall.Request):\n"                                //
    "  ...     greeting = f\"{server.request_verb(request).name} \"\n"                               //
    "  ...     greeting += server.request_path_parameter(request, \"name\")\n"                       //
    "  ...     server.reply_content(request, server.request_body(request),\n"                        //
    "  ...                          headers=(f\"x-greeting: {greeting}\",))";

static PyType_Slot Request_slots[] = {
    {Py_tp_doc, (void*)doc_Request},
    {Py_tp_dealloc, (void*)Request_dealloc},
    {0, NULL},
};

PyType_Spec RequestSpec = {
    .name = "ucall.Request",
    .basicsize = sizeof(Request),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = Request_slots,
};

PyTypeObject* RequestType = NULL;

#pragma endregion Request Type

#pragma region Typed Handlers

/** The scalar a parameter's annotation names, which request text and JSON values convert to. */
typedef enum scalar_kind_t {
    any_k = 0,
    text_k,
    integer_k,
    real_k,
    boolean_k,
    bytes_k,
} scalar_kind_t;

/** Where a parameter is looked up first: a template placeholder, or the query. */
typedef enum parameter_origin_t {
    origin_query_k = 0,
    origin_path_k,
} parameter_origin_t;

/** One handler parameter, resolved once at registration and read by every request. */
typedef struct parameter_t {

    /** UTF-8 of the interned name the @c Endpoint keeps, for the path and query lookups. */
    ucall_bytes_view_t name;

    /** The value a request without one binds, or NULL when the request must supply it. */
    PyObject* default_value;

    /** The annotated type the value converts to. */
    scalar_kind_t kind;

    /** Whether a placeholder of the URI template is looked up before the query. */
    parameter_origin_t origin;
} parameter_t;

/** The parameters a typed handler may take, laid out inline in its @c Endpoint. */
enum { max_parameters_k = 16 };

typedef struct Endpoint {
    PyObject ob_base;

    /** The server that registered the route, borrowed: the server owns the endpoint, and its
     *  callbacks run only inside a poll holding the server. */
    Server* server;

    /** The registered function. */
    PyObject* handler;

    /** Every parameter's interned name in signature order, a tuple, or NULL for a raw handler. */
    PyObject* names;

    /** The vectorcall names tuple, the tail of @c names after the positional-only ones, or NULL. */
    PyObject* keywords;

    /** The positional-only parameters, which lead the signature and are passed by position. */
    size_t positional_count;

    /** Entries of @c parameters in use. */
    size_t parameters_count;

    /** The parameter table, in signature order. */
    parameter_t parameters[max_parameters_k];
} Endpoint;

/** The Python type a scalar kind checks JSON values against, or NULL for any value. */
static PyTypeObject* scalar_type(scalar_kind_t kind) {
    switch (kind) {
    case text_k: return &PyUnicode_Type;
    case integer_k: return &PyLong_Type;
    case real_k: return &PyFloat_Type;
    case boolean_k: return &PyBool_Type;
    case bytes_k: return &PyBytes_Type;
    default: return NULL;
    }
}

/** Whether @p data spells @p spelling in any ASCII case. */
static int spells_as(char const* data, size_t length, char const* spelling) {
    size_t index = 0;
    for (; index != length && spelling[index]; ++index) {
        char const letter = data[index];
        if ((letter >= 'A' && letter <= 'Z' ? (char)(letter - 'A' + 'a') : letter) != spelling[index]) return 0;
    }
    return index == length && !spelling[index];
}

/** Converts request text to @p kind as `int` and `float` do, decoding UTF-8 with @p errors. */
static PyObject* scalar_from_text(char const* data, size_t length, scalar_kind_t kind, char const* errors) {
    if (kind == bytes_k) return PyBytes_FromStringAndSize(data, (Py_ssize_t)length);
    if (kind == boolean_k) {
        static char const* const true_spellings[] = {"1", "true", "yes", "on"};
        static char const* const false_spellings[] = {"0", "false", "no", "off"};
        for (size_t index = 0; index != sizeof(true_spellings) / sizeof(true_spellings[0]); ++index) {
            if (spells_as(data, length, true_spellings[index])) Py_RETURN_TRUE;
            if (spells_as(data, length, false_spellings[index])) Py_RETURN_FALSE;
        }
    }
    PyObject* const text = PyUnicode_DecodeUTF8(data, (Py_ssize_t)length, errors);
    if (!text || kind == any_k || kind == text_k) return text;
    PyObject* const value = kind == integer_k ? PyNumber_Long(text)
                            : kind == real_k  ? PyFloat_FromString(text)
                                              : PyErr_Format(PyExc_ValueError, "expected a boolean, got %R", text);
    Py_DECREF(text);
    return value;
}

/** Converts a query value to @p kind, percent-decoded with "+" as a space as by `unquote_plus`. */
static PyObject* scalar_from_query(ucall_bytes_view_t text, scalar_kind_t kind) {
    char inline_buffer[256];
    char* const decoded = text.length <= sizeof(inline_buffer) ? inline_buffer : PyMem_Malloc(text.length);
    if (!decoded) return PyErr_NoMemory();
    size_t length = 0;
    ucall_status_t const status = ucall_decode_percent(text, (ucall_byte_t*)decoded, &length, ucall_percent_query_k);
    PyObject* const value = status == ucall_status_success_k
                                ? scalar_from_text(decoded, length, kind, "replace")
                                : PyErr_Format(PyExc_ValueError, "a '%%' in the query lacks two hexadecimal digits");
    if (decoded != inline_buffer) PyMem_Free(decoded);
    return value;
}

/** Checks a JSON field against @p kind, widening integers to floats and text to bytes. */
static PyObject* scalar_from_json(PyObject* value, scalar_kind_t kind) {
    PyTypeObject* const type = scalar_type(kind);
    if (!type) return Py_NewRef(value);
    if (kind == real_k && PyLong_Check(value) && !PyBool_Check(value)) return PyNumber_Float(value);
    if (kind == bytes_k && PyUnicode_Check(value)) return PyUnicode_AsUTF8String(value);
    if (Py_TYPE(value) != type) {
        PyObject* const expected = ucall_py_type_name(type);
        PyObject* const got = expected ? ucall_py_type_name(Py_TYPE(value)) : NULL;
        if (got) PyErr_Format(PyExc_ValueError, "expected %U, got %U", expected, got);
        Py_XDECREF(got);
        Py_XDECREF(expected);
        return NULL;
    }
    return Py_NewRef(value);
}

/** Parses the request body once as a JSON object, an empty body reading as an empty one. */
static PyObject* request_document(ucall_server_t server, ucall_received_http_request_t request) {
    ucall_outcome_t outcome = {0};
    ucall_bytes_view_t body = {0};
    ucall_server_request_body_t extract = {server, &outcome, request, &body};
    ucall_server_request_body(&extract);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    if (!body.length) return PyDict_New();
    yyjson_read_err error = {0};
    // yyjson writes into its input only with `YYJSON_READ_INSITU`, which is never set.
    yyjson_doc* const parsed = yyjson_read_opts(
        (char*)body.data, body.length, YYJSON_READ_ALLOW_INF_AND_NAN | YYJSON_READ_BIGNUM_AS_RAW, NULL, &error);
    PyObject* document = parsed ? ucall_py_object_from_json(yyjson_doc_get_root(parsed))
                                : PyErr_Format(PyExc_ValueError, "the body is not JSON: %s at byte %zu", error.msg,
                                               error.pos);
    yyjson_doc_free(parsed);
    if (document && !PyDict_Check(document)) {
        Py_CLEAR(document);
        PyErr_SetString(PyExc_ValueError, "expected a JSON object body");
    }
    return document;
}

/** Binds parameter @p index of @p endpoint from @p request, parsing @p document on first need. */
static PyObject* bind_parameter(Endpoint const* endpoint, size_t index, ucall_received_http_request_t request,
                                PyObject** document) {
    parameter_t const* const parameter = &endpoint->parameters[index];
    ucall_server_t const server = endpoint->server->handle;
    ucall_bytes_view_t text = {0};
    int found = parameter->origin == origin_path_k
                    ? find_text(lookup_path_parameter, server, request, parameter->name, &text)
                    : 0;
    if (found)
        return found > 0 ? scalar_from_text((char const*)text.data, text.length, parameter->kind, "surrogateescape")
                         : NULL;
    found = find_text(lookup_query, server, request, parameter->name, &text);
    if (found) return found > 0 ? scalar_from_query(text, parameter->kind) : NULL;
    if (!*document && !(*document = request_document(server, request))) return NULL;
    PyObject* const name = PyTuple_GetItem(endpoint->names, (Py_ssize_t)index);
    PyObject* const field = PyDict_GetItemWithError(*document, name);
    if (field) return scalar_from_json(field, parameter->kind);
    if (PyErr_Occurred()) return NULL;
    if (parameter->default_value) return Py_NewRef(parameter->default_value);
    return PyErr_Format(PyExc_ValueError, "missing parameter %R", name);
}

/** Answers 400 with the text of the pending binding failure, which it clears. */
static void reply_refusal(ucall_server_t server, ucall_received_http_request_t request) {
    PyObject* const error = PyErr_GetRaisedException();
    PyObject* const text = PyUnicode_FromFormat("%S\n", error);
    Py_ssize_t length = 0;
    char const* const message = text ? PyUnicode_AsUTF8AndSize(text, &length) : NULL;
    if (!message) PyErr_Clear();
    reply_failure(server, &request, ucall_http_status_bad_request_k, message ? message : "", (size_t)length);
    Py_XDECREF(text);
    Py_DECREF(error);
}

/** Answers a typed handler's request with what it returned, None answering 204. */
static int reply_result(ucall_server_t server, ucall_received_http_request_t request, PyObject* result) {
    if (result == Py_None)
        return reply_content(server, request, ucall_http_status_no_content_k, NULL, 0, (ucall_bytes_view_t) {0});
    PyObject* body = NULL;
    ucall_bytes_view_t const* header = NULL;
    if (serialize_result(result, &body, &header) != 0) return -1;
    Py_buffer buffer;
    int replied = PyObject_GetBuffer(body, &buffer, PyBUF_SIMPLE);
    if (replied == 0) {
        replied = reply_content(server, request, ucall_http_status_ok_k, header, 1,
                                (ucall_bytes_view_t) {buffer.buf, (size_t)buffer.len});
        PyBuffer_Release(&buffer);
    }
    Py_DECREF(body);
    return replied;
}

/** Runs a handler taking the server and the request on the polling thread. */
static void call_request_endpoint([[maybe_unused]] ucall_server_t server, ucall_received_http_request_t handle,
                                  void* context) {
    PyGILState_STATE const state = PyGILState_Ensure();
    Endpoint* const endpoint = (Endpoint*)context;
    PyObject* const request = request_new(endpoint->server, handle);
    if (!request) {
        ucall_py_report_handler_failure(endpoint->handler);
        reply_failure(endpoint->server->handle, &handle, ucall_http_status_service_unavailable_k, reply_failed_k,
                      strlen(reply_failed_k));
        PyGILState_Release(state);
        return;
    }
    PyObject* const arguments[] = {(PyObject*)endpoint->server, request};
    PyObject* const result = PyObject_Vectorcall(endpoint->handler, arguments, 2, NULL);
    if (!result || (result != Py_None && request_send_result(endpoint->server, (Request*)request, result) != 0)) {
        ucall_py_report_handler_failure(endpoint->handler);
        request_fail(endpoint->server, (Request*)request, ucall_http_status_internal_error_k, reply_failed_k);
    }
    Py_XDECREF(result);
    Py_DECREF(request);
    PyGILState_Release(state);
}

/** Binds a typed handler's parameters, runs it on the polling thread, and replies. */
static void call_typed_endpoint([[maybe_unused]] ucall_server_t server_handle, ucall_received_http_request_t request,
                                void* context) {
    PyGILState_STATE const state = PyGILState_Ensure();
    Endpoint* const endpoint = (Endpoint*)context;
    ucall_server_t const server = endpoint->server->handle;
    // One leading slot lets the callee prepend to it, as `PY_VECTORCALL_ARGUMENTS_OFFSET` allows.
    PyObject* arguments[1 + max_parameters_k] = {NULL};
    PyObject** const values = arguments + 1;
    PyObject* document = NULL;
    size_t bound = 0;
    while (bound != endpoint->parameters_count && (values[bound] = bind_parameter(endpoint, bound, request, &document)))
        ++bound;
    Py_XDECREF(document);
    if (bound != endpoint->parameters_count) {
        if (PyErr_ExceptionMatches(PyExc_ValueError) || PyErr_ExceptionMatches(PyExc_TypeError))
            reply_refusal(server, request);
        else {
            ucall_py_report_handler_failure(endpoint->handler);
            reply_failure(server, &request, ucall_http_status_internal_error_k, reply_failed_k, strlen(reply_failed_k));
        }
    }
    else {
        PyObject* const result = PyObject_Vectorcall(
            endpoint->handler, values, endpoint->positional_count | PY_VECTORCALL_ARGUMENTS_OFFSET, endpoint->keywords);
        if (!result || reply_result(server, request, result) != 0) {
            ucall_py_report_handler_failure(endpoint->handler);
            reply_failure(server, &request, ucall_http_status_internal_error_k, reply_failed_k, strlen(reply_failed_k));
        }
        Py_XDECREF(result);
    }
    for (size_t index = 0; index != bound; ++index) Py_DECREF(values[index]);
    PyGILState_Release(state);
}

/** Whether the URI template @p path captures @p name, as "{name}" or "{*name}". */
static int template_captures(ucall_bytes_view_t path, ucall_bytes_view_t name) {
    for (size_t index = 0; index != path.length; ++index) {
        if (path.data[index] != '{') continue;
        size_t start = index + 1;
        if (start != path.length && path.data[start] == '*') ++start;
        size_t end = start;
        while (end != path.length && path.data[end] != '}') ++end;
        if (end != path.length && end - start == name.length && memcmp(path.data + start, name.data, name.length) == 0)
            return 1;
        index = end == path.length ? end - 1 : end;
    }
    return 0;
}

/** The scalar kind @p annotation names, or -1 for any type but the five scalars. */
static int scalar_from_annotation(PyObject* annotation) {
    for (int kind = text_k; kind <= bytes_k; ++kind)
        if (annotation == (PyObject*)scalar_type((scalar_kind_t)kind)) return kind;
    return -1;
}

/** Fills one parameter from an `inspect.Parameter`, or refuses it with a @c TypeError. */
static int endpoint_resolve_parameter(Endpoint* endpoint, PyObject* parameter, PyObject* hints, PyObject* empty,
                                      PyObject* qualname, ucall_bytes_view_t path) {
    size_t const index = endpoint->parameters_count;
    PyObject* name = PyObject_GetAttrString(parameter, "name");
    if (!name) return -1;
    PyUnicode_InternInPlace(&name);
    PyTuple_SetItem(endpoint->names, (Py_ssize_t)index, name);
    PyObject* const kind_object = PyObject_GetAttrString(parameter, "kind");
    long const kind = kind_object ? PyLong_AsLong(kind_object) : -1;
    Py_XDECREF(kind_object);
    if (kind == -1 && PyErr_Occurred()) return -1;
    // `inspect.Parameter.kind` is 0 for positional-only, 2 for `*args` and 4 for `**kwargs`.
    if (kind == 2 || kind == 4) {
        PyErr_Format(PyExc_TypeError, "%S cannot bind *%U from a request", qualname, name);
        return -1;
    }
    PyObject* const annotation = PyDict_GetItemWithError(hints, name);
    if (!annotation && PyErr_Occurred()) return -1;
    int const scalar = annotation ? scalar_from_annotation(annotation) : any_k;
    if (scalar < 0) {
        PyErr_Format(PyExc_TypeError,
                     "%S annotates %U as %S, not a scalar; a raw handler takes (server, request: Request)", qualname,
                     name, annotation);
        return -1;
    }
    PyObject* const default_value = PyObject_GetAttrString(parameter, "default");
    if (!default_value) return -1;
    Py_ssize_t length = 0;
    char const* const spelled = PyUnicode_AsUTF8AndSize(name, &length);
    if (!spelled) {
        Py_DECREF(default_value);
        return -1;
    }
    parameter_t* const target = &endpoint->parameters[index];
    target->name = (ucall_bytes_view_t) {(ucall_byte_t const*)spelled, (size_t)length};
    target->kind = (scalar_kind_t)scalar;
    target->origin = template_captures(path, target->name) ? origin_path_k : origin_query_k;
    target->default_value = default_value == empty ? NULL : Py_NewRef(default_value);
    Py_DECREF(default_value);
    endpoint->parameters_count = index + 1;
    if (kind == 0) ++endpoint->positional_count;
    return 0;
}

/**
 *  @brief Resolves the handler's signature once, choosing the callback that serves its requests.
 *  @param[in] path The URI template, whose placeholders bind before the query.
 *  @param[out] callback Receives @c call_request_endpoint or @c call_typed_endpoint.
 *  @return 0 on success, -1 with an exception set otherwise.
 */
static int endpoint_resolve(Endpoint* endpoint, ucall_bytes_view_t path,
                            ucall_received_http_request_callback_t* callback) {
    PyObject* const handler = endpoint->handler;
    PyObject *inspect = NULL, *typing = NULL, *signature = NULL, *hints = NULL, *parameters = NULL, *empty = NULL,
             *qualname = NULL;
    int resolved = -1;
    inspect = PyImport_ImportModule("inspect");
    PyObject* const coroutine = inspect ? PyObject_CallMethod(inspect, "iscoroutinefunction", "O", handler) : NULL;
    if (!coroutine) goto finished;
    Py_DECREF(coroutine);
    if (coroutine == Py_True) {
        PyErr_Format(PyExc_TypeError,
                     "%R is a coroutine function: register a plain function that hands its request " //
                     "to a coroutine of your own, which replies through the server",
                     handler);
        goto finished;
    }
    typing = PyImport_ImportModule("typing");
    signature = typing ? PyObject_CallMethod(inspect, "signature", "O", handler) : NULL;
    hints = signature ? PyObject_CallMethod(typing, "get_type_hints", "O", handler) : NULL;
    if (!hints) goto finished;
    PyObject* const mapping = PyObject_GetAttrString(signature, "parameters");
    PyObject* const listed = mapping ? PyObject_CallMethod(mapping, "values", NULL) : NULL;
    parameters = listed ? PySequence_List(listed) : NULL;
    Py_XDECREF(listed);
    Py_XDECREF(mapping);
    PyObject* const parameter_type = parameters ? PyObject_GetAttrString(inspect, "Parameter") : NULL;
    empty = parameter_type ? PyObject_GetAttrString(parameter_type, "empty") : NULL;
    Py_XDECREF(parameter_type);
    if (!empty) goto finished;
    qualname = PyObject_GetAttrString(handler, "__qualname__");
    if (!qualname) {
        PyErr_Clear();
        qualname = PyObject_Repr(handler);
        if (!qualname) goto finished;
    }

    Py_ssize_t const count = PyList_Size(parameters);
    if (count == 2) {
        PyObject* const name = PyObject_GetAttrString(PyList_GetItem(parameters, 1), "name");
        PyObject* const annotation = name ? PyDict_GetItemWithError(hints, name) : NULL;
        Py_XDECREF(name);
        if (annotation == (PyObject*)RequestType) {
            *callback = call_request_endpoint;
            resolved = 0;
            goto finished;
        }
        if (PyErr_Occurred()) goto finished;
    }
    if (count > max_parameters_k) {
        PyErr_Format(PyExc_TypeError, "%S takes %zd parameters, more than the %d a request binds", qualname, count,
                     (int)max_parameters_k);
        goto finished;
    }
    endpoint->names = PyTuple_New(count);
    if (!endpoint->names) goto finished;
    for (Py_ssize_t index = 0; index != count; ++index)
        if (endpoint_resolve_parameter(endpoint, PyList_GetItem(parameters, index), hints, empty, qualname, path) != 0)
            goto finished;
    if (endpoint->positional_count != (size_t)count) {
        endpoint->keywords = PyTuple_GetSlice(endpoint->names, (Py_ssize_t)endpoint->positional_count, count);
        if (!endpoint->keywords) goto finished;
    }
    *callback = call_typed_endpoint;
    resolved = 0;

finished:
    Py_XDECREF(qualname);
    Py_XDECREF(empty);
    Py_XDECREF(parameters);
    Py_XDECREF(hints);
    Py_XDECREF(signature);
    Py_XDECREF(typing);
    Py_XDECREF(inspect);
    return resolved;
}

static int Endpoint_traverse(Endpoint* self, visitproc visit, void* arg) {
    Py_VISIT(Py_TYPE((PyObject*)self));
    Py_VISIT(self->handler);
    for (size_t index = 0; index != self->parameters_count; ++index) Py_VISIT(self->parameters[index].default_value);
    return 0;
}

static int Endpoint_clear(Endpoint* self) {
    Py_CLEAR(self->handler);
    for (size_t index = 0; index != self->parameters_count; ++index) Py_CLEAR(self->parameters[index].default_value);
    return 0;
}

static void Endpoint_dealloc(Endpoint* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    PyObject_GC_UnTrack(self);
    Endpoint_clear(self);
    Py_CLEAR(self->keywords);
    Py_CLEAR(self->names);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

static PyType_Slot Endpoint_slots[] = {
    {Py_tp_doc, (void*)"One plain route: its handler and the parameters it binds from each request."},
    {Py_tp_traverse, (void*)Endpoint_traverse},
    {Py_tp_clear, (void*)Endpoint_clear},
    {Py_tp_dealloc, (void*)Endpoint_dealloc},
    {0, NULL},
};

PyType_Spec EndpointSpec = {
    .name = "ucall.Endpoint",
    .basicsize = sizeof(Endpoint),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = Endpoint_slots,
};

PyTypeObject* EndpointType = NULL;

#pragma endregion Typed Handlers

#pragma region Batch Endpoints

typedef struct BatchEndpoint {
    PyObject ob_base;

    /** The endpoint the polling verbs address. */
    ucall_http_batch_endpoint_t handle;

    /** The identity of the server that registered it, which every verb compares with its own. */
    uint64_t identity;

    /** The server that registered it, borrowed: its callbacks run only inside a poll holding the
     *  server. */
    Server* server;

    /** The function handed each batch as a list of requests. */
    PyObject* handler;
} BatchEndpoint;

/** Runs a batch endpoint's Python handler with the server and a list of its requests, on its
 *  draining thread or, for a local one, on the thread polling the loop that collected them. */
static void call_batch_endpoint([[maybe_unused]] ucall_server_t server, ucall_received_http_request_t const* handles,
                                size_t count, void* context) {
    PyGILState_STATE const state = PyGILState_Ensure();
    BatchEndpoint* const endpoint = (BatchEndpoint*)context;
    PyObject* const held = PyTuple_New((Py_ssize_t)count);
    size_t created = 0;
    for (; held && created != count; ++created) {
        PyObject* const request = request_new(endpoint->server, handles[created]);
        if (!request) break;
        PyTuple_SetItem(held, (Py_ssize_t)created, request);
    }
    PyObject* const requests = held && created == count ? PySequence_List(held) : NULL;
    PyObject* const arguments[] = {(PyObject*)endpoint->server, requests};
    PyObject* const result = requests ? PyObject_Vectorcall(endpoint->handler, arguments, 2, NULL) : NULL;
    if (!result) {
        ucall_py_report_handler_failure(endpoint->handler);
        for (size_t index = 0; index != created; ++index)
            request_fail(endpoint->server, (Request*)PyTuple_GetItem(held, (Py_ssize_t)index),
                         ucall_http_status_internal_error_k, reply_failed_k);
        for (size_t index = created; index != count; ++index) {
            ucall_received_http_request_t handle = handles[index];
            reply_failure(endpoint->server->handle, &handle, ucall_http_status_service_unavailable_k, reply_failed_k,
                          strlen(reply_failed_k));
        }
    }
    Py_XDECREF(result);
    Py_XDECREF(requests);
    Py_XDECREF(held);
    PyGILState_Release(state);
}

static int BatchEndpoint_traverse(BatchEndpoint* self, visitproc visit, void* arg) {
    Py_VISIT(Py_TYPE((PyObject*)self));
    Py_VISIT(self->handler);
    return 0;
}

static int BatchEndpoint_clear(BatchEndpoint* self) {
    Py_CLEAR(self->handler);
    return 0;
}

static void BatchEndpoint_dealloc(BatchEndpoint* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    PyObject_GC_UnTrack(self);
    BatchEndpoint_clear(self);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

/** The batch endpoint @p object names, refusing any other object and another server's endpoint;
 *  the library refuses a local one where only a pooled one polls. */
static BatchEndpoint* server_batch_endpoint(Server* self, PyObject* object) {
    if (!Py_IS_TYPE(object, PooledBatchEndpointType) && !Py_IS_TYPE(object, LocalBatchEndpointType)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name)
            PyErr_Format(PyExc_TypeError,
                         "'endpoint' must be a ucall.PooledBatchEndpoint or LocalBatchEndpoint, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    BatchEndpoint* const endpoint = (BatchEndpoint*)object;
    if (endpoint->identity == self->identity) return endpoint;
    ucall_py_raise_status(ucall_status_invalid_argument_k, "the endpoint was registered on another server");
    return NULL;
}

static char const doc_Server_take_pooled_batch[] =                                               //
    "take_pooled_batch(endpoint, timeout_microseconds=0) -> None\n"                              //
    "\n"                                                                                         //
    "Runs the endpoint's handler on this thread if a batch is due, waiting for one at most\n"    //
    "`timeout_microseconds`.\n"                                                                  //
    "\n"                                                                                         //
    "Each pooled batch endpoint has one polling owner, and the wait polls no event loop.\n"      //
    "\n"                                                                                         //
    "Args:\n"                                                                                    //
    "  endpoint (PooledBatchEndpoint): An endpoint this server registered.\n"                    //
    "  timeout_microseconds (int, optional): The longest wait in microseconds; 0 checks once.\n" //
    "\n"                                                                                         //
    "Raises:\n"                                                                                  //
    "  Error: The server failed, or another server registered the endpoint.\n"                   //
    "\n"                                                                                         //
    "Example:\n"                                                                                 //
    "  >>> server.take_pooled_batch(endpoint, timeout_microseconds=1_000)";

static PyObject* Server_take_pooled_batch(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *object = NULL, *timeout = NULL;
    ucall_py_argument_t const arguments[] = {{"endpoint", &object}, {"timeout_microseconds", &timeout}};
    if (ucall_py_parse_fast("take_pooled_batch", values, count, names, 1, 2, arguments, 2) != 0) return NULL;
    BatchEndpoint* const endpoint = server_batch_endpoint(self, object);
    size_t microseconds = 0;
    if (!endpoint || ucall_py_size_from_object(timeout, "timeout_microseconds", &microseconds) != 0) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_take_pooled_batch_t take = {self->handle, &outcome, endpoint->handle, microseconds};
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_take_pooled_batch(&take);
    Py_END_ALLOW_THREADS;
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    Py_RETURN_NONE;
}

static char const doc_Server_take_pooled_batches[] =                                  //
    "take_pooled_batches(endpoint, /) -> None\n"                                      //
    "\n"                                                                              //
    "Runs every due batch on this thread, sleeping in between, until `stop()`.\n"     //
    "\n"                                                                              //
    "Requests still queued at the stop are answered without a call to the handler.\n" //
    "\n"                                                                              //
    "Raises:\n"                                                                       //
    "  Error: The server failed, or another server registered the endpoint.\n"        //
    "\n"                                                                              //
    "Example:\n"                                                                      //
    "  >>> with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:\n"      //
    "  ...     draining = pool.submit(server.take_pooled_batches, endpoint)";

static PyObject* Server_take_pooled_batches(Server* self, PyObject* object) {
    BatchEndpoint* const endpoint = server_batch_endpoint(self, object);
    if (!endpoint) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_take_pooled_batches_t take = {self->handle, &outcome, endpoint->handle};
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_take_pooled_batches(&take);
    Py_END_ALLOW_THREADS;
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    Py_RETURN_NONE;
}

static char const doc_Server_batch_endpoint_statistics[] =                                         //
    "batch_endpoint_statistics(endpoint, /) -> dict[str, int]\n"                                   //
    "\n"                                                                                           //
    "Counts the batches the endpoint handed out since registration, and why each fired.\n"         //
    "\n"                                                                                           //
    "Each counter is read on its own, so a snapshot of an endpoint being polled is not one\n"      //
    "instant, and batches a stop released count nowhere.\n"                                        //
    "\n"                                                                                           //
    "Returns:\n"                                                                                   //
    "  dict[str, int]: `batches` handed to the handler and the `requests` in them, then the\n"     //
    "    `filled_batches` that reached `max_size`, the `ready_batches` that reached `min_size`,\n" //
    "    and the `expired_batches` that waited out `max_latency_microseconds`.\n"                  //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> counters = server.batch_endpoint_statistics(endpoint)\n"                                //
    "  >>> counters[\"requests\"] / max(counters[\"batches\"], 1)\n"                               //
    "  0.0";

static PyObject* Server_batch_endpoint_statistics(Server* self, PyObject* object) {
    BatchEndpoint* const endpoint = server_batch_endpoint(self, object);
    if (!endpoint) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_batch_endpoint_statistics_t counters = {0};
    ucall_server_batch_endpoint_statistics_t query = {self->handle, &outcome, endpoint->handle, &counters};
    ucall_server_batch_endpoint_statistics(&query);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return Py_BuildValue("{sKsKsKsKsK}",                                                //
                         "batches", (unsigned long long)counters.batches,               //
                         "requests", (unsigned long long)counters.requests,             //
                         "filled_batches", (unsigned long long)counters.filled_batches, //
                         "ready_batches", (unsigned long long)counters.ready_batches,   //
                         "expired_batches", (unsigned long long)counters.expired_batches);
}

static PyGetSetDef BatchEndpoint_getset[] = {
    {"handler", ucall_py_get_optional, NULL, "The function handed each batch.",
     (void*)offsetof(BatchEndpoint, handler)},
    {NULL, NULL, NULL, NULL, NULL},
};

static char const doc_PooledBatchEndpoint[] =                                                              //
    "One pooled batching route of a server, drained by one application thread.\n"                          //
    "\n"                                                                                                   //
    "Requests matching it from every event loop share one queue, which `Server.take_pooled_batch`\n"       //
    "and `Server.take_pooled_batches` hand to `handler(server, requests)` once enough arrived or the\n"    //
    "oldest waited long enough. The handler runs on the draining thread and replies to each request,\n"    //
    "in any order.\n"                                                                                      //
    "\n"                                                                                                   //
    "Example:\n"                                                                                           //
    "  >>> @server.add_http_pooled_batch_endpoint(\"/infer\", ucall.Verb.POST, min_size=8, max_size=64)\n" //
    "  ... def infer(server: ucall.Server, requests: list[ucall.Request]):\n"                              //
    "  ...     for request in requests:\n"                                                                 //
    "  ...         server.reply_content(request, bytes(server.request_body(request)))\n"                   //
    "  >>> infer in server.pooled_batch_endpoints\n"                                                       //
    "  True";

static PyType_Slot PooledBatchEndpoint_slots[] = {
    {Py_tp_doc, (void*)doc_PooledBatchEndpoint}, {Py_tp_traverse, (void*)BatchEndpoint_traverse},
    {Py_tp_clear, (void*)BatchEndpoint_clear},   {Py_tp_dealloc, (void*)BatchEndpoint_dealloc},
    {Py_tp_getset, BatchEndpoint_getset},        {0, NULL},
};

PyType_Spec PooledBatchEndpointSpec = {
    .name = "ucall.PooledBatchEndpoint",
    .basicsize = sizeof(BatchEndpoint),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = PooledBatchEndpoint_slots,
};

PyTypeObject* PooledBatchEndpointType = NULL;

static char const doc_LocalBatchEndpoint[] =                                                              //
    "One local batching route of a server, which each event loop fires on its own requests.\n"            //
    "\n"                                                                                                  //
    "The handler runs inside `take_call` or `take_calls` on the loop that collected the batch, so no\n"   //
    "thread drains the endpoint and its batches mix no two loops; the handler must not take calls.\n"     //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.add_http_local_batch_endpoint(\"/infer\", ucall.Verb.POST, min_size=8, max_size=64)\n" //
    "  ... def infer(server: ucall.Server, requests: list[ucall.Request]):\n"                             //
    "  ...     for request in requests:\n"                                                                //
    "  ...         server.reply_content(request, bytes(server.request_body(request)))\n"                  //
    "  >>> infer in server.pooled_batch_endpoints\n"                                                      //
    "  False";

static PyType_Slot LocalBatchEndpoint_slots[] = {
    {Py_tp_doc, (void*)doc_LocalBatchEndpoint}, {Py_tp_traverse, (void*)BatchEndpoint_traverse},
    {Py_tp_clear, (void*)BatchEndpoint_clear},  {Py_tp_dealloc, (void*)BatchEndpoint_dealloc},
    {Py_tp_getset, BatchEndpoint_getset},       {0, NULL},
};

PyType_Spec LocalBatchEndpointSpec = {
    .name = "ucall.LocalBatchEndpoint",
    .basicsize = sizeof(BatchEndpoint),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE | Py_TPFLAGS_DISALLOW_INSTANTIATION,
    .slots = LocalBatchEndpoint_slots,
};

PyTypeObject* LocalBatchEndpointType = NULL;

#pragma endregion Batch Endpoints

#pragma region Server

static char const doc_Server[] =                                                                       //
    "Server(*interfaces, backend=Backend.AUTOMATIC, cpu_class_ceiling=None,\n"                         //
    "    log=None, log_level=LogLevel.DEBUG, log_format=LogFormat.HUMAN, metrics=None,\n"              //
    "    reply_timeout_microseconds=0)\n"                                                              //
    "\n"                                                                                               //
    "An HTTP server over one or more interfaces, polled by threads the application starts.\n"          //
    "\n"                                                                                               //
    "It starts no threads: each event loop needs one owner calling `take_calls`, and each pooled\n"    //
    "batch endpoint one calling `take_pooled_batches`, as one `ThreadPoolExecutor` worker each,\n"     //
    "while `run` serves the simplest server on the calling thread. Register every endpoint before\n"   //
    "the first loop opens. Its verbs read and answer the `Request` handles it hands out.\n"            //
    "\n"                                                                                               //
    "A subclass that defines `__del__` calls `super().__del__()`, which closes the server before\n"    //
    "a collected cycle clears the endpoints, interfaces and log it calls into.\n"                      //
    "\n"                                                                                               //
    "Args:\n"                                                                                          //
    "  *interfaces (Interface): Where to answer; none answers on `DEFAULT_ADDRESS`.\n"                 //
    "  backend (Backend, optional): The I/O implementation. Defaults to `Backend.AUTOMATIC`.\n"        //
    "  cpu_class_ceiling (CPUClass, optional): The newest CPU kernels to use; the newest compiled\n"   //
    "    class fitting both it and this machine runs. None sets no ceiling.\n"                         //
    "  log (Callable[[LogLevel, str], object], optional): Receives every line the server writes,\n"    //
    "    on whichever thread wrote it, holding the interpreter lock; None writes nothing.\n"           //
    "  log_level (LogLevel, optional): The least severe line `log` receives. Defaults to DEBUG.\n"     //
    "  log_format (LogFormat, optional): How lines are spelled. Defaults to `LogFormat.HUMAN`.\n"      //
    "  metrics (Metrics, optional): Where to send StatsD datagrams; None sends none.\n"                //
    "  reply_timeout_microseconds (int, optional): How long a request may stay unreplied before its\n" //
    "    event loop answers it 504 itself; 0 takes 30 seconds.\n"                                      //
    "\n"                                                                                               //
    "Raises:\n"                                                                                        //
    "  Error: An interface that cannot be bound, such as an address in use, or a reply directory\n"    //
    "    that cannot be opened.\n"                                                                     //
    "\n"                                                                                               //
    "Example:\n"                                                                                       //
    "  >>> server = ucall.Server(ucall.Interface(\"127.0.0.1:0\"), backend=ucall.Backend.POSIX)\n"     //
    "  >>> server.event_loops, server.backend\n"                                                       //
    "  (1, <Backend.POSIX: 1>)";

/** The interfaces a server answers on: the positional @c Interface objects, or the default one. */
static PyObject* server_interfaces(PyObject* positional) {
    Py_ssize_t const count = PyTuple_Size(positional);
    for (Py_ssize_t index = 0; index != count; ++index)
        if (!PyObject_TypeCheck(PyTuple_GetItem(positional, index), InterfaceType)) {
            PyObject* const type_name = ucall_py_type_name(Py_TYPE(PyTuple_GetItem(positional, index)));
            if (type_name) PyErr_Format(PyExc_TypeError, "Server() takes ucall.Interface arguments, got %U", type_name);
            Py_XDECREF(type_name);
            return NULL;
        }
    if (count) return Py_NewRef(positional);
    PyObject* const address = PyUnicode_FromString(ucall_py_default_address_k);
    PyObject* const fallback = address ? PyObject_Vectorcall((PyObject*)InterfaceType, &address, 1, NULL) : NULL;
    PyObject* const interfaces = fallback ? PyTuple_Pack(1, fallback) : NULL;
    Py_XDECREF(fallback);
    Py_XDECREF(address);
    return interfaces;
}

/** Views the StatsD settings of @p metrics, a @c Metrics, in @p config; @p tags keeps the tag
 *  views. */
static int server_metrics(PyObject* metrics, ucall_server_options_t* config, ucall_py_header_lines_t* tags) {
    if (!metrics) return ucall_py_header_lines_from_object(NULL, tags);
    Metrics const* const source = (Metrics const*)metrics;
    if (ucall_py_text_from_object(source->address, "address", &config->metrics_address) != 0 ||
        (source->prefix && ucall_py_text_from_object(source->prefix, "prefix", &config->metrics_prefix) != 0) ||
        ucall_py_header_lines_from_object(source->tags, tags) != 0)
        return -1;
    config->metrics_sample_rate = (float)source->sample_rate;
    config->metrics_tags = tags->views;
    config->metrics_tags_count = tags->count;
    config->metrics_interval_microseconds = (size_t)source->interval_microseconds;
    return 0;
}

static PyObject* Server_new(PyTypeObject* type, PyObject* positional, PyObject* keywords) {
    PyObject *backend = NULL, *cpu_class_ceiling = NULL, *log = NULL, *log_level = NULL, *log_format = NULL,
             *metrics = NULL, *reply_timeout = NULL;
    ucall_py_argument_t const arguments[] = {{"backend", &backend},
                                             {"cpu_class_ceiling", &cpu_class_ceiling},
                                             {"log", &log},
                                             {"log_level", &log_level},
                                             {"log_format", &log_format},
                                             {"metrics", &metrics},
                                             {"reply_timeout_microseconds", &reply_timeout}};
    if (ucall_py_parse_tuple("Server", NULL, keywords, 0, 0, arguments, sizeof(arguments) / sizeof(arguments[0])) != 0)
        return NULL;
    ucall_server_options_t config = {0};
    int backend_value = ucall_io_backend_automatic_k, cpu_class_value = ucall_cpu_class_unknown_k;
    if (ucall_py_enum_from_object(backend, "backend", &ucall_py_backend_enum, &backend_value) != 0 ||
        ucall_py_class_from_object(cpu_class_ceiling, "cpu_class_ceiling", &ucall_py_cpu_class_enum,
                                   &cpu_class_value) != 0 ||
        ucall_py_size_from_object(reply_timeout, "reply_timeout_microseconds", &config.reply_timeout_microseconds) != 0)
        return NULL;
    config.backend = (ucall_io_backend_t)backend_value;
    config.cpu_class_ceiling = (ucall_cpu_class_t)cpu_class_value;
    if (ucall_py_log_from_objects(log, log_level, log_format, &config.log) != 0) return NULL;
    if (log == Py_None) log = NULL;
    if (metrics == Py_None) metrics = NULL;
    if (metrics && !Py_IS_TYPE(metrics, MetricsType)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(metrics));
        if (type_name) PyErr_Format(PyExc_TypeError, "'metrics' must be a ucall.Metrics, got %U", type_name);
        Py_XDECREF(type_name);
        return NULL;
    }
    ucall_py_header_lines_t tags;
    if (server_metrics(metrics, &config, &tags) != 0) return NULL;

    PyObject* const interfaces = server_interfaces(positional);
    if (!interfaces) {
        ucall_py_header_lines_release(&tags);
        return NULL;
    }
    Py_ssize_t const interfaces_count = PyTuple_Size(interfaces);
    size_t directories_count = 0;
    for (Py_ssize_t index = 0; index != interfaces_count; ++index)
        directories_count += (size_t)PyTuple_Size(((Interface*)PyTuple_GetItem(interfaces, index))->reply_directories);
    ucall_network_interface_t* const network_interfaces = PyMem_Calloc((size_t)interfaces_count,
                                                                       sizeof(ucall_network_interface_t));
    ucall_noise_key_t* const keys = PyMem_Calloc((size_t)interfaces_count, sizeof(ucall_noise_key_t));
    ucall_bytes_view_t* const directories = PyMem_Calloc(directories_count ? directories_count : 1,
                                                         sizeof(ucall_bytes_view_t));
    Server* const self = network_interfaces && keys && directories
                             ? (Server*)((allocfunc)PyType_GetSlot(type, Py_tp_alloc))(type, 0)
                             : NULL;
    if (!self) {
        if (!PyErr_Occurred()) PyErr_NoMemory();
        PyMem_Free(network_interfaces);
        PyMem_Free(keys);
        PyMem_Free(directories);
        ucall_py_header_lines_release(&tags);
        Py_DECREF(interfaces);
        return NULL;
    }
    self->interfaces = interfaces;
    self->log = Py_XNewRef(log);
    self->stage = server_serving_k;
    int filled = 0;
    ucall_bytes_view_t* directory = directories;
    for (Py_ssize_t index = 0; filled == 0 && index != interfaces_count; ++index) {
        Interface const* const source = (Interface const*)PyTuple_GetItem(interfaces, index);
        ucall_network_interface_t* const target = &network_interfaces[index];
        Py_ssize_t address_length = 0, device_length = 0;
        char const* const address = PyUnicode_AsUTF8AndSize(source->address, &address_length);
        char const* const device = source->device_name ? PyUnicode_AsUTF8AndSize(source->device_name, &device_length)
                                                       : NULL;
        if (!address || (source->device_name && !device)) filled = -1;
        target->address = (ucall_bytes_view_t) {(ucall_byte_t const*)address, (size_t)address_length};
        if (source->descriptor >= 0) target->listen_descriptor = &source->descriptor;
        target->device_name = (ucall_bytes_view_t) {(ucall_byte_t const*)device, (size_t)device_length};
        target->security = source->security;
        target->key_exchange = source->key_exchange;
        target->send_policy = source->send_policy;
        if (source->noise_private_key) {
            memcpy(keys[index], PyBytes_AsString(source->noise_private_key), sizeof(ucall_noise_key_t));
            target->noise_private_key = (ucall_noise_key_t const*)&keys[index];
        }
        if (source->peer_authorizer) {
            target->peer_authorizer = ucall_py_authorize_peer;
            target->peer_authorizer_context = source->peer_authorizer;
        }
        if (source->noise_peer_key)
            target->noise_peer_key = (ucall_noise_key_t const*)PyBytes_AsString(source->noise_peer_key);
        if (source->noise_pre_shared_key)
            target->noise_pre_shared_key = (ucall_noise_key_t const*)PyBytes_AsString(source->noise_pre_shared_key);
        target->event_loops = (size_t)source->event_loops;
        target->max_concurrent_connections = (size_t)source->max_concurrent_connections;
        target->max_pipelined_requests = (size_t)source->max_pipelined_requests;
        target->max_request_bytes = (size_t)source->max_request_bytes;
        target->reply_directories = directory;
        target->reply_directories_count = (size_t)PyTuple_Size(source->reply_directories);
        for (size_t position = 0; filled == 0 && position != target->reply_directories_count; ++position)
            filled = ucall_py_text_from_object(PyTuple_GetItem(source->reply_directories, (Py_ssize_t)position),
                                               "reply_directories", directory++);
    }
    config.interfaces = network_interfaces;
    config.interfaces_count = (size_t)interfaces_count;
    self->endpoints = filled == 0 ? PyList_New(0) : NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_init_t init = {&self->handle, &outcome, &config, NULL};
    if (self->endpoints) ucall_server_init(&init);
    memset(keys, 0, (size_t)interfaces_count * sizeof(ucall_noise_key_t));
    PyMem_Free(network_interfaces);
    PyMem_Free(keys);
    PyMem_Free(directories);
    ucall_py_header_lines_release(&tags);
    if (!self->endpoints || ucall_py_raise_outcome(&outcome) != 0) {
        Py_DECREF(self);
        return NULL;
    }
    self->identity = ucall_server_identity(self->handle);
    return (PyObject*)self;
}

static int Server_traverse(Server* self, visitproc visit, void* arg) {
    Py_VISIT(Py_TYPE((PyObject*)self));
    Py_VISIT(self->interfaces);
    Py_VISIT(self->endpoints);
    Py_VISIT(self->log);
    return 0;
}

/** Cuts and closes a server a collected cycle holds before any of that cycle is cleared, as the C
 *  handle calls into its endpoints, interfaces and log until the close returns. */
static void Server_finalize(Server* self) {
    PyObject* const pending = PyErr_GetRaisedException();
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_stop(self->handle);
    ucall_server_stop(self->handle);
    ucall_server_close(self->handle);
    Py_END_ALLOW_THREADS;
    PyErr_SetRaisedException(pending);
}

static int Server_clear(Server* self) {
    Py_CLEAR(self->endpoints);
    Py_CLEAR(self->interfaces);
    Py_CLEAR(self->log);
    return 0;
}

static void Server_dealloc(Server* self) {
    PyTypeObject* const type = Py_TYPE((PyObject*)self);
    PyObject_GC_UnTrack(self);
    // Every polling caller holds a reference, so none is inside the server when the last one goes.
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_free(self->handle);
    Py_END_ALLOW_THREADS;
    Server_clear(self);
    ((freefunc)PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
}

/** A registration as a decorator: <tt>functools.partial(self.method, path, verb, **keywords)</tt>. */
static PyObject* registration_decorator(Server* self, char const* method, PyObject* path, PyObject* verb,
                                        PyObject* keywords) {
    PyObject* const functools = PyImport_ImportModule("functools");
    PyObject* const partial = functools ? PyObject_GetAttrString(functools, "partial") : NULL;
    PyObject* const bound = partial ? PyObject_GetAttrString((PyObject*)self, method) : NULL;
    PyObject* const arguments = bound ? PyTuple_Pack(3, bound, path, verb) : NULL;
    PyObject* const decorator = arguments ? PyObject_Call(partial, arguments, keywords) : NULL;
    Py_XDECREF(arguments);
    Py_XDECREF(bound);
    Py_XDECREF(partial);
    Py_XDECREF(functools);
    return decorator;
}

/** The decorator @c add_http_endpoint returns without a handler, passing @p body_delivery on. */
static PyObject* server_route(Server* self, PyObject* path, PyObject* verb, PyObject* body_delivery) {
    PyObject* const keywords = body_delivery ? Py_BuildValue("{sO}", "body_delivery", body_delivery) : NULL;
    if (body_delivery && !keywords) return NULL;
    PyObject* const decorator = registration_decorator(self, "add_http_endpoint", path, verb, keywords);
    Py_XDECREF(keywords);
    return decorator;
}

/** Refuses a @p handler that cannot be called. */
static int handler_callable(PyObject* handler) {
    if (PyCallable_Check(handler)) return 0;
    PyObject* const type_name = ucall_py_type_name(Py_TYPE(handler));
    if (type_name) PyErr_Format(PyExc_TypeError, "'handler' must be callable, got %U", type_name);
    Py_XDECREF(type_name);
    return -1;
}

static char const doc_Server_add_http_endpoint[] =                                                         //
    "add_http_endpoint(path, verb, handler=None, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable\n" //
    "\n"                                                                                                   //
    "Routes `verb` requests matching the URI template `path` to `handler`, on the polling thread.\n"       //
    "\n"                                                                                                   //
    "A handler taking `(server, request)`, the second annotated `Request`, receives the request,\n"        //
    "which it may answer later from any thread through the server, and what it returns other than\n"       //
    "None is the reply. Any other handler's parameters, annotated `str`, `int`, `float`, `bool` or\n"      //
    "`bytes` or left bare, bind by name from a path placeholder, then the query, then a JSON object\n"     //
    "body, then their defaults; a missing or malformed value answers 400, and None returned answers\n"     //
    "204. Returned bytes-like objects reply as binary, `str` as UTF-8 text, and anything else as\n"        //
    "JSON. An exception answers 500.\n"                                                                    //
    "\n"                                                                                                   //
    "Args:\n"                                                                                              //
    "  path (str): A URI template such as `/users/{name}` or `/files/{*path}`.\n"                          //
    "  verb (Verb): The method to answer; `Verb.ANY` answers every one.\n"                                 //
    "  handler (Callable, optional): The function to route to; omitted, the call returns a\n"              //
    "    decorator registering the function it decorates.\n"                                               //
    "  body_delivery (BodyDelivery, optional): `BodyDelivery.STREAMED` runs the handler once the\n"        //
    "    headers arrived, its body pulled through `request_body_chunks`. Defaults to buffered.\n"          //
    "\n"                                                                                                   //
    "Returns:\n"                                                                                           //
    "  Callable: `handler` itself, or the decorator without one.\n"                                        //
    "\n"                                                                                                   //
    "Raises:\n"                                                                                            //
    "  TypeError: A parameter that cannot bind, such as `*args` or one annotated `list`.\n"                //
    "  Error: A duplicate route or an invalid template.\n"                                                 //
    "\n"                                                                                                   //
    "Example:\n"                                                                                           //
    "  >>> def scale(value: float, factor: float = 2.0):\n"                                                //
    "  ...     return value * factor\n"                                                                    //
    "  >>> server.add_http_endpoint(\"/scale/{value}\", ucall.Verb.GET, scale) is scale\n"                 //
    "  True";

static PyObject* Server_add_http_endpoint(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *path = NULL, *verb = NULL, *handler = NULL, *body_delivery = NULL;
    ucall_py_argument_t const arguments[] = {{"path", &path},
                                             {"verb", &verb},
                                             {"handler", &handler},
                                             {"body_delivery", &body_delivery}};
    if (ucall_py_parse_fast("add_http_endpoint", values, count, names, 2, 3, arguments, 4) != 0) return NULL;
    if (!handler) return server_route(self, path, verb, body_delivery);
    ucall_bytes_view_t template_view;
    int verb_value = 0, body_delivery_value = ucall_body_delivery_buffered_k;
    if (ucall_py_text_from_object(path, "path", &template_view) != 0 ||
        ucall_py_enum_from_object(verb, "verb", &ucall_py_verb_enum, &verb_value) != 0 ||
        ucall_py_enum_from_object(body_delivery, "body_delivery", &ucall_py_body_delivery_enum, &body_delivery_value) !=
            0 ||
        handler_callable(handler) != 0)
        return NULL;
    Endpoint* const endpoint = PyObject_GC_New(Endpoint, EndpointType);
    if (!endpoint) return NULL;
    memset((char*)endpoint + sizeof(PyObject), 0, sizeof(Endpoint) - sizeof(PyObject));
    endpoint->server = self;
    endpoint->handler = Py_NewRef(handler);
    PyObject_GC_Track(endpoint);
    ucall_received_http_request_callback_t callback = NULL;
    if (endpoint_resolve(endpoint, template_view, &callback) != 0) {
        Py_DECREF(endpoint);
        return NULL;
    }
    ucall_outcome_t outcome = {0};
    ucall_server_add_http_endpoint_t add = {
        self->handle,
        &outcome,
        template_view,
        (ucall_verb_t)verb_value,
        callback,
        endpoint,
        (ucall_body_delivery_t)body_delivery_value,
    };
    ucall_server_add_http_endpoint(&add);
    int const added = ucall_py_raise_outcome(&outcome) == 0 && PyList_Append(self->endpoints, (PyObject*)endpoint) == 0;
    Py_DECREF(endpoint);
    return added ? Py_NewRef(handler) : NULL;
}

static char const doc_Server_add_http_pooled_batch_endpoint[] =                                         //
    "add_http_pooled_batch_endpoint(path, verb, handler=None, /, min_size=0, max_size=0,\n"             //
    "    max_latency_microseconds=0) -> PooledBatchEndpoint\n"                                          //
    "\n"                                                                                                //
    "Queues matching requests from every event loop for `handler(server, requests)`, in batches.\n"     //
    "\n"                                                                                                //
    "A batch is due once `min_size` requests arrived, `max_size` are queued, or the oldest waited\n"    //
    "`max_latency_microseconds`. The handler runs on the thread draining the returned endpoint with\n"  //
    "`take_pooled_batch` or `take_pooled_batches`, and replies to each request.\n"                      //
    "\n"                                                                                                //
    "Args:\n"                                                                                           //
    "  path (str): A URI template such as \"/infer\".\n"                                                //
    "  verb (Verb): The method to answer; `Verb.ANY` answers every one.\n"                              //
    "  handler (Callable[[Server, list[Request]], object], optional): The function handed each\n"       //
    "    batch; omitted, the call returns a decorator registering the function it decorates.\n"         //
    "  min_size (int, optional): Requests that make a batch due at once; 0 means 1.\n"                  //
    "  max_size (int, optional): Requests one batch holds at most; 0 means 32.\n"                       //
    "  max_latency_microseconds (int, optional): The longest the oldest request waits for a batch to\n" //
    "    fill, in microseconds; 0 means 10 ms.\n"                                                       //
    "\n"                                                                                                //
    "Returns:\n"                                                                                        //
    "  PooledBatchEndpoint: The endpoint to drain, or the decorator returning it.\n"                    //
    "\n"                                                                                                //
    "Raises:\n"                                                                                         //
    "  Error: A duplicate route or an invalid template.\n"                                              //
    "\n"                                                                                                //
    "Example:\n"                                                                                        //
    "  >>> endpoint = server.add_http_pooled_batch_endpoint(\"/sizes\", ucall.Verb.POST,\n"             //
    "  ...                                                  lambda server, requests: None, 4)\n"        //
    "  >>> endpoint in server.pooled_batch_endpoints\n"                                                 //
    "  True";

static char const doc_Server_add_http_local_batch_endpoint[] =                                          //
    "add_http_local_batch_endpoint(path, verb, handler=None, /, min_size=0, max_size=0,\n"              //
    "    max_latency_microseconds=0) -> LocalBatchEndpoint\n"                                           //
    "\n"                                                                                                //
    "Batches matching requests on each event loop apart for `handler(server, requests)`.\n"             //
    "\n"                                                                                                //
    "Takes the bounds of `add_http_pooled_batch_endpoint`, but each event loop runs the handler on\n"   //
    "its own requests inside `take_call` or `take_calls`, so nothing drains the endpoint, its\n"        //
    "batches mix no two loops, and the handler must not take calls.\n"                                  //
    "\n"                                                                                                //
    "Args:\n"                                                                                           //
    "  path (str): A URI template such as \"/infer\".\n"                                                //
    "  verb (Verb): The method to answer; `Verb.ANY` answers every one.\n"                              //
    "  handler (Callable[[Server, list[Request]], object], optional): The function handed each\n"       //
    "    batch; omitted, the call returns a decorator registering the function it decorates.\n"         //
    "  min_size (int, optional): Requests that make a batch due at once; 0 means 1.\n"                  //
    "  max_size (int, optional): Requests one batch holds at most; 0 means 32.\n"                       //
    "  max_latency_microseconds (int, optional): The longest the oldest request waits for a batch to\n" //
    "    fill, in microseconds; 0 means 10 ms.\n"                                                       //
    "\n"                                                                                                //
    "Returns:\n"                                                                                        //
    "  LocalBatchEndpoint: The endpoint to count, or the decorator returning it.\n"                     //
    "\n"                                                                                                //
    "Raises:\n"                                                                                         //
    "  Error: A duplicate route or an invalid template.\n"                                              //
    "\n"                                                                                                //
    "Example:\n"                                                                                        //
    "  >>> endpoint = server.add_http_local_batch_endpoint(\"/sizes\", ucall.Verb.POST,\n"              //
    "  ...                                                 lambda server, requests: None, 4)\n"         //
    "  >>> endpoint in server.pooled_batch_endpoints\n"                                                 //
    "  False";

static PyObject* server_add_batch_endpoint(Server* self, char const* method, PyTypeObject* type,
                                           void (*add_endpoint)(ucall_server_add_http_pooled_batch_endpoint_t*),
                                           PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *path = NULL, *verb = NULL, *handler = NULL, *min_size = NULL, *max_size = NULL, *max_latency = NULL;
    ucall_py_argument_t const arguments[] = {{"path", &path},         {"verb", &verb},
                                             {"handler", &handler},   {"min_size", &min_size},
                                             {"max_size", &max_size}, {"max_latency_microseconds", &max_latency}};
    if (ucall_py_parse_fast(method, values, count, names, 2, 6, arguments, 6) != 0) return NULL;
    if (!handler) {
        PyObject* keywords = PyDict_New();
        for (size_t index = 3; keywords && index != 6; ++index)
            if (*arguments[index].value &&
                PyDict_SetItemString(keywords, arguments[index].name, *arguments[index].value) != 0)
                Py_CLEAR(keywords);
        PyObject* const decorator = keywords ? registration_decorator(self, method, path, verb, keywords) : NULL;
        Py_XDECREF(keywords);
        return decorator;
    }
    ucall_bytes_view_t template_view;
    int verb_value = 0;
    size_t minimum = 0, maximum = 0, latency = 0;
    if (ucall_py_text_from_object(path, "path", &template_view) != 0 ||
        ucall_py_enum_from_object(verb, "verb", &ucall_py_verb_enum, &verb_value) != 0 ||
        ucall_py_size_from_object(min_size, "min_size", &minimum) != 0 ||
        ucall_py_size_from_object(max_size, "max_size", &maximum) != 0 ||
        ucall_py_size_from_object(max_latency, "max_latency_microseconds", &latency) != 0 ||
        handler_callable(handler) != 0)
        return NULL;
    BatchEndpoint* const endpoint = PyObject_GC_New(BatchEndpoint, type);
    if (!endpoint) return NULL;
    endpoint->handle = NULL;
    endpoint->identity = self->identity;
    endpoint->server = self;
    endpoint->handler = Py_NewRef(handler);
    PyObject_GC_Track(endpoint);
    ucall_outcome_t outcome = {0};
    ucall_server_add_http_pooled_batch_endpoint_t add = {
        self->handle, &outcome, template_view, (ucall_verb_t)verb_value, call_batch_endpoint, endpoint,
        minimum,      maximum,  latency,       &endpoint->handle};
    add_endpoint(&add);
    if (ucall_py_raise_outcome(&outcome) != 0 || PyList_Append(self->endpoints, (PyObject*)endpoint) != 0) {
        Py_DECREF(endpoint);
        return NULL;
    }
    return (PyObject*)endpoint;
}

static PyObject* Server_add_http_pooled_batch_endpoint(Server* self, PyObject* const* values, Py_ssize_t count,
                                                       PyObject* names) {
    return server_add_batch_endpoint(self, "add_http_pooled_batch_endpoint", PooledBatchEndpointType,
                                     ucall_server_add_http_pooled_batch_endpoint, values, count, names);
}

static PyObject* Server_add_http_local_batch_endpoint(Server* self, PyObject* const* values, Py_ssize_t count,
                                                      PyObject* names) {
    return server_add_batch_endpoint(self, "add_http_local_batch_endpoint", LocalBatchEndpointType,
                                     ucall_server_add_http_local_batch_endpoint, values, count, names);
}

/** Parses @c get and its siblings, which differ only in @p verb. */
static PyObject* server_route_verb(Server* self, char const* name, ucall_verb_t verb, PyObject* const* values,
                                   Py_ssize_t count, PyObject* names) {
    PyObject *path = NULL, *body_delivery = NULL;
    ucall_py_argument_t const arguments[] = {{"path", &path}, {"body_delivery", &body_delivery}};
    if (ucall_py_parse_fast(name, values, count, names, 1, 1, arguments, 2) != 0) return NULL;
    PyObject* const member = ucall_py_enum_to_object(&ucall_py_verb_enum, verb);
    PyObject* const decorator = member ? server_route(self, path, member, body_delivery) : NULL;
    Py_XDECREF(member);
    return decorator;
}

static char const doc_Server_get[] =                                                                      //
    "get(path, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable[[F], F]\n"                          //
    "\n"                                                                                                  //
    "Registers the decorated function for GET requests matching the URI template `path`.\n"               //
    "\n"                                                                                                  //
    "Args:\n"                                                                                             //
    "  path (str): A URI template such as \"/users/{name}\".\n"                                           //
    "  body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.\n" //
    "\n"                                                                                                  //
    "Returns:\n"                                                                                          //
    "  Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.\n"              //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.get(\"/users/{name}\")\n"                                                              //
    "  ... def user(name: str, verbose: bool = False):\n"                                                 //
    "  ...     return {\"name\": name, \"verbose\": verbose}";

static PyObject* Server_get(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_route_verb(self, "get", ucall_verb_get_k, values, count, names);
}

static char const doc_Server_post[] =                                                                     //
    "post(path, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable[[F], F]\n"                         //
    "\n"                                                                                                  //
    "Registers the decorated function for POST requests matching the URI template `path`.\n"              //
    "\n"                                                                                                  //
    "Args:\n"                                                                                             //
    "  path (str): A URI template such as \"/sum\".\n"                                                    //
    "  body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.\n" //
    "\n"                                                                                                  //
    "Returns:\n"                                                                                          //
    "  Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.\n"              //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.post(\"/sum\")\n"                                                                      //
    "  ... def sum(a: int, b: float = 0.5):\n"                                                            //
    "  ...     return a + b";

static PyObject* Server_post(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_route_verb(self, "post", ucall_verb_post_k, values, count, names);
}

static char const doc_Server_put[] =                                                                      //
    "put(path, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable[[F], F]\n"                          //
    "\n"                                                                                                  //
    "Registers the decorated function for PUT requests matching the URI template `path`.\n"               //
    "\n"                                                                                                  //
    "Args:\n"                                                                                             //
    "  path (str): A URI template such as `/files/{*path}`.\n"                                            //
    "  body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.\n" //
    "\n"                                                                                                  //
    "Returns:\n"                                                                                          //
    "  Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.\n"              //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.put(\"/files/{*path}\")\n"                                                             //
    "  ... def store(server: ucall.Server, request: ucall.Request):\n"                                    //
    "  ...     return len(server.request_body(request))";

static PyObject* Server_put(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_route_verb(self, "put", ucall_verb_put_k, values, count, names);
}

static char const doc_Server_delete[] =                                                                   //
    "delete(path, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable[[F], F]\n"                       //
    "\n"                                                                                                  //
    "Registers the decorated function for DELETE requests matching the URI template `path`.\n"            //
    "\n"                                                                                                  //
    "Args:\n"                                                                                             //
    "  path (str): A URI template such as `/files/{*path}`.\n"                                            //
    "  body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.\n" //
    "\n"                                                                                                  //
    "Returns:\n"                                                                                          //
    "  Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.\n"              //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.delete(\"/files/{*path}\")\n"                                                          //
    "  ... def remove(path: str):\n"                                                                      //
    "  ...     return None";

static PyObject* Server_delete(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_route_verb(self, "delete", ucall_verb_delete_k, values, count, names);
}

static char const doc_Server_patch[] =                                                                    //
    "patch(path, /, *, body_delivery=BodyDelivery.BUFFERED) -> Callable[[F], F]\n"                        //
    "\n"                                                                                                  //
    "Registers the decorated function for PATCH requests matching the URI template `path`.\n"             //
    "\n"                                                                                                  //
    "Args:\n"                                                                                             //
    "  path (str): A URI template such as \"/users/{name}\".\n"                                           //
    "  body_delivery (BodyDelivery, optional): When the handler runs, as `add_http_endpoint` takes it.\n" //
    "\n"                                                                                                  //
    "Returns:\n"                                                                                          //
    "  Callable[[F], F]: A decorator calling `add_http_endpoint`, returning the function.\n"              //
    "\n"                                                                                                  //
    "Example:\n"                                                                                          //
    "  >>> @server.patch(\"/users/{name}\")\n"                                                            //
    "  ... def rename(name: str, alias: str):\n"                                                          //
    "  ...     return f\"{name} is {alias}\"";

static PyObject* Server_patch(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    return server_route_verb(self, "patch", ucall_verb_patch_k, values, count, names);
}

/** The largest @c event_loops among the interfaces as the server resolved them: its parallelism. */
static size_t server_event_loops(Server* self) {
    ucall_server_options_t const* const resolved = ucall_server_options(self->handle);
    size_t event_loops = 0;
    for (size_t index = 0; resolved && index != resolved->interfaces_count; ++index)
        if (resolved->interfaces[index].event_loops > event_loops)
            event_loops = resolved->interfaces[index].event_loops;
    return event_loops;
}

static size_t event_loop_index(PyObject* object, int* failed) {
    size_t index = 0;
    *failed = ucall_py_size_from_object(object, "event_loop", &index);
    return index;
}

static char const doc_Server_take_call[] =                                                              //
    "take_call(event_loop=0, timeout_microseconds=0) -> bool\n"                                         //
    "\n"                                                                                                //
    "Advances one event loop and runs its ready handlers on this thread.\n"                             //
    "\n"                                                                                                //
    "Each loop has one polling owner, and handlers run inside the call, so a slow one delays\n"         //
    "its return past `timeout_microseconds`.\n"                                                         //
    "\n"                                                                                                //
    "Args:\n"                                                                                           //
    "  event_loop (int, optional): The loop to advance, below `event_loops`. Defaults to 0.\n"          //
    "  timeout_microseconds (int, optional): The longest wait for I/O in microseconds; 0 polls once.\n" //
    "\n"                                                                                                //
    "Returns:\n"                                                                                        //
    "  bool: False once the loop retired after `stop()`, with nothing left to take.\n"                  //
    "\n"                                                                                                //
    "Raises:\n"                                                                                         //
    "  Error: An `event_loop` past the last one, or an I/O failure.\n"                                  //
    "\n"                                                                                                //
    "Example:\n"                                                                                        //
    "  >>> while server.take_call(0, timeout_microseconds=1_000): pass";

static PyObject* Server_take_call(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject *loop = NULL, *timeout = NULL;
    ucall_py_argument_t const arguments[] = {{"event_loop", &loop}, {"timeout_microseconds", &timeout}};
    if (ucall_py_parse_fast("take_call", values, count, names, 0, 2, arguments, 2) != 0) return NULL;
    int failed = 0;
    size_t microseconds = 0;
    size_t const index = event_loop_index(loop, &failed);
    if (failed || ucall_py_size_from_object(timeout, "timeout_microseconds", &microseconds) != 0) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_take_call_t take = {self->handle, &outcome, index, microseconds};
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_take_call(&take);
    Py_END_ALLOW_THREADS;
    if (outcome.status == ucall_status_connection_closed_k) Py_RETURN_FALSE;
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    Py_RETURN_TRUE;
}

static char const doc_Server_take_calls[] =                                                       //
    "take_calls(event_loop=0) -> None\n"                                                          //
    "\n"                                                                                          //
    "Drives one event loop on this thread until `stop()` or an I/O failure.\n"                    //
    "\n"                                                                                          //
    "The interpreter lock is released meanwhile and taken back only to run handlers, so one\n"    //
    "thread per loop serves in parallel with the others. Signals reach Python only once it\n"     //
    "returns, so call it from threads other than the main one.\n"                                 //
    "\n"                                                                                          //
    "Args:\n"                                                                                     //
    "  event_loop (int, optional): The loop to drive, below `event_loops`. Defaults to 0.\n"      //
    "\n"                                                                                          //
    "Raises:\n"                                                                                   //
    "  Error: An `event_loop` past the last one, or an I/O failure.\n"                            //
    "\n"                                                                                          //
    "Example:\n"                                                                                  //
    "  >>> with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:\n" //
    "  ...     polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]";

static PyObject* Server_take_calls(Server* self, PyObject* const* values, Py_ssize_t count, PyObject* names) {
    PyObject* loop = NULL;
    ucall_py_argument_t const arguments[] = {{"event_loop", &loop}};
    if (ucall_py_parse_fast("take_calls", values, count, names, 0, 1, arguments, 1) != 0) return NULL;
    int failed = 0;
    size_t const index = event_loop_index(loop, &failed);
    if (failed) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_server_take_calls_t take = {self->handle, &outcome, index};
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_take_calls(&take);
    Py_END_ALLOW_THREADS;
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    Py_RETURN_NONE;
}

static Py_ssize_t server_pooled_batch_endpoints_count(Server* self) {
    Py_ssize_t const count = self->endpoints ? PyList_Size(self->endpoints) : 0;
    Py_ssize_t batches = 0;
    for (Py_ssize_t index = 0; index != count; ++index)
        batches += Py_IS_TYPE(PyList_GetItem(self->endpoints, index), PooledBatchEndpointType);
    return batches;
}

static char const doc_Server_run[] =                                                               //
    "run() -> None\n"                                                                              //
    "\n"                                                                                           //
    "Serves a server of one event loop and no pooled batch endpoints on the calling thread.\n"     //
    "\n"                                                                                           //
    "It returns after `stop()` or `KeyboardInterrupt`, polling in slices of 100 ms and checking\n" //
    "for signals between them, and once stopped it lets the loop finish the requests in flight;\n" //
    "a second `KeyboardInterrupt` cuts them.\n"                                                    //
    "\n"                                                                                           //
    "Raises:\n"                                                                                    //
    "  RuntimeError: The server has more than one event loop or any pooled batch endpoint.\n"      //
    "  KeyboardInterrupt: Ctrl+C arrived while serving.\n"                                         //
    "  Error: An I/O failure, `Status.CONTENDED` while another call polls the loop, which keeps\n" //
    "    serving, or `Status.UNINITIALIZED` once the server was closed.\n"                         //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:\n"                   //
    "  ...     running = pool.submit(server.run)\n"                                                //
    "  ...     server.stop()";

/** Whether @p self still serves, read under its section since @c stop may run on any thread. */
static int server_serving(Server* self) {
    ucall_py_section_t section;
    ucall_py_section_begin(&section, (PyObject*)self);
    int const serving = self->stage == server_serving_k;
    ucall_py_section_end(&section);
    return serving;
}

/** Moves the server out of serving and answers whether it was still serving, so that @c run asks
 *  for the drain only when no @c stop or @c close asked first, as a second stop would cut. */
static int server_stop_serving(Server* self) {
    ucall_py_section_t section;
    ucall_py_section_begin(&section, (PyObject*)self);
    int const serving = self->stage == server_serving_k;
    self->stage = server_stopping_k;
    ucall_py_section_end(&section);
    return serving;
}

/** Whether a take was refused outright, as another call polls the loop or the server was closed. */
static bool server_take_refused(ucall_outcome_t const* outcome) {
    return outcome->status == ucall_status_contended_k || outcome->status == ucall_status_uninitialized_k;
}

static PyObject* Server_run(Server* self, [[maybe_unused]] PyObject* unused) {
    Py_ssize_t const batches = server_pooled_batch_endpoints_count(self);
    size_t const event_loops = server_event_loops(self);
    if (event_loops != 1 || batches)
        return PyErr_Format(PyExc_RuntimeError,
                            "Server.run() polls one event loop on the calling thread, and this server has %zu event " //
                            "loops and %zd pooled batch endpoints, so poll each loop with take_calls and drain each " //
                            "pooled batch endpoint with take_pooled_batches on threads of your own.",
                            event_loops, batches);
    ucall_outcome_t outcome = {0};
    int failed = 0;
    // A take refused before this call polled once leaves the server to whoever polls or closed it.
    bool polled = false;
    while (!failed && server_serving(self) && outcome.status == ucall_status_success_k) {
        ucall_server_take_call_t take = {self->handle, &outcome, 0, ucall_py_interrupt_period_microseconds_k};
        Py_BEGIN_ALLOW_THREADS;
        ucall_server_take_call(&take);
        Py_END_ALLOW_THREADS;
        if (!polled && server_take_refused(&outcome)) return ucall_py_raise_outcome(&outcome), NULL;
        polled = true;
        // A close on another thread may take the loop over between two slices.
        bool const closing = outcome.status == ucall_status_contended_k && !server_serving(self);
        failed = (outcome.status != ucall_status_connection_closed_k && !closing &&
                  ucall_py_raise_outcome(&outcome) != 0) ||
                 PyErr_CheckSignals() != 0;
    }
    // Handlers draining below run on this thread, so the exception that ended serving waits aside.
    PyObject* interrupted = PyErr_GetRaisedException();
    if (server_stop_serving(self)) ucall_server_stop(self->handle);
    ucall_outcome_t drained = {0};
    // Slices keep Ctrl+C live through the drain, and a second one cuts what it still waits for.
    while (drained.status == ucall_status_success_k) {
        ucall_server_take_call_t take = {self->handle, &drained, 0, ucall_py_interrupt_period_microseconds_k};
        Py_BEGIN_ALLOW_THREADS;
        ucall_server_take_call(&take);
        Py_END_ALLOW_THREADS;
        if (!polled && server_take_refused(&drained)) return ucall_py_raise_outcome(&drained), NULL;
        polled = true;
        if (PyErr_CheckSignals() == 0) continue;
        PyObject* const again = PyErr_GetRaisedException();
        if (interrupted) Py_DECREF(again);
        else interrupted = again;
        ucall_server_stop(self->handle);
    }
    // A close on another thread may poll the loop itself while it drains, and it was closed after.
    if (drained.status == ucall_status_connection_closed_k || drained.status == ucall_status_contended_k ||
        drained.status == ucall_status_uninitialized_k)
        drained.status = ucall_status_success_k;
    if (interrupted) {
        PyErr_SetRaisedException(interrupted);
        return NULL;
    }
    if (ucall_py_raise_outcome(&drained) != 0) return NULL;
    Py_RETURN_NONE;
}

static char const doc_Server_stop[] =                                                                  //
    "stop() -> None\n"                                                                                 //
    "\n"                                                                                               //
    "Asks the server to stop, waking every polling caller, of loops and batch endpoints, to return.\n" //
    "\n"                                                                                               //
    "The first call drains: no new connections, idle ones close, and it waits for the requests\n"      //
    "already held, which close their connections after their replies. A second call cuts:\n"           //
    "requests still held are abandoned and their connections reset. A request nobody replies to\n"     //
    "is answered 504 once the server's reply deadline passes.\n"                                       //
    "\n"                                                                                               //
    "Safe from any thread and from a handler. Join the polling threads before releasing\n"             //
    "the server.\n"                                                                                    //
    "\n"                                                                                               //
    "Example:\n"                                                                                       //
    "  >>> server.stop()";

static PyObject* Server_stop(Server* self, [[maybe_unused]] PyObject* unused) {
    server_stop_serving(self);
    ucall_server_stop(self->handle);
    Py_RETURN_NONE;
}

static char const doc_Server_close[] =                                                             //
    "close() -> None\n"                                                                            //
    "\n"                                                                                           //
    "Drains the server as a first `stop` does, so requests already received can still reply,\n"    //
    "while the thread polling each loop keeps polling it until it retires, or this thread polls\n" //
    "it when none did; never call it from a handler, as the drain waits for the call running\n"    //
    "it. Its other verbs and those of the clients bound to it raise `UninitializedError`, and\n"   //
    "`run` on another thread returns; a second call does nothing, a `stop` after it still cuts,\n" //
    "and it never raises. Once the drain ends, its sockets, buffers and threads are released at\n" //
    "once.\n"                                                                                      //
    "\n"                                                                                           //
    "Example:\n"                                                                                   //
    "  >>> with ucall.Server(ucall.Interface(\"127.0.0.1:0\")) as server:\n"                       //
    "  ...     server.addresses[0].startswith(\"127.0.0.1:\")\n"                                   //
    "  True";

static PyObject* Server_close(Server* self, [[maybe_unused]] PyObject* unused) {
    server_stop_serving(self);
    // The drain runs handlers, which take the GIL, on this thread or the ones polling the loops.
    Py_BEGIN_ALLOW_THREADS;
    ucall_server_close(self->handle);
    Py_END_ALLOW_THREADS;
    Py_RETURN_NONE;
}

static PyObject* Server_enter(PyObject* self, [[maybe_unused]] PyObject* unused) { return Py_NewRef(self); }

static PyObject* Server_exit(Server* self, [[maybe_unused]] PyObject* const* values, [[maybe_unused]] Py_ssize_t count,
                             [[maybe_unused]] PyObject* names) {
    return Server_close(self, NULL);
}

static char const doc_Server_event_loop_statistics[] =                                           //
    "event_loop_statistics(event_loop, /) -> dict[str, int]\n"                                   //
    "\n"                                                                                         //
    "Counts what one event loop did since initialization.\n"                                     //
    "\n"                                                                                         //
    "Divided by `requests`, the counters price one call.\n"                                      //
    "\n"                                                                                         //
    "Args:\n"                                                                                    //
    "  event_loop (int): The loop to read, below `event_loops`.\n"                               //
    "\n"                                                                                         //
    "Returns:\n"                                                                                 //
    "  dict[str, int]: `polls`, `empty_polls`, `kernel_enters`, `submissions`, `completions`,\n" //
    "    `kernel_entries`, `cancellations`, `accepts`, `requests`, `receive_rearms`,\n"          //
    "    `bytes_received`,\n"                                                                    //
    "    `bytes_sent`, `bytes_copied`, `zero_copy_sends`, `zero_copy_fallbacks`,\n"              //
    "    `copying_sends`, `file_reads_asynchronous`, `file_reads_blocking`, `bytes_read`,\n"     //
    "    `file_window_overlaps`, `linger_resets`, `ready_passes`, `replied_dequeues`,\n"         //
    "    `refused_requests`, `handshake_failures`, `authorizer_refusals`, `shed_connections`,\n" //
    "    `windows_unpinned`, `receive_slices_refused`, `receive_pool_buffers`,\n"                //
    "    `receive_pool_buffer_bytes` and `replies_timed_out`, each read on its own.\n"           //
    "\n"                                                                                         //
    "Raises:\n"                                                                                  //
    "  Error: An `event_loop` past the last one.\n"                                              //
    "\n"                                                                                         //
    "Example:\n"                                                                                 //
    "  >>> server.event_loop_statistics(0)[\"requests\"]\n"                                      //
    "  0";

static PyObject* Server_event_loop_statistics(Server* self, PyObject* const* values, Py_ssize_t count,
                                              PyObject* names) {
    PyObject* loop = NULL;
    ucall_py_argument_t const arguments[] = {{"event_loop", &loop}};
    if (ucall_py_parse_fast("event_loop_statistics", values, count, names, 1, 1, arguments, 1) != 0) return NULL;
    int failed = 0;
    size_t const index = event_loop_index(loop, &failed);
    if (failed) return NULL;
    ucall_outcome_t outcome = {0};
    ucall_event_loop_statistics_t counters = {0};
    ucall_server_event_loop_statistics_t query = {self->handle, &outcome, index, &counters};
    ucall_server_event_loop_statistics(&query);
    if (ucall_py_raise_outcome(&outcome) != 0) return NULL;
    return Py_BuildValue("{sKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsKsK}",                //
                         "polls", (unsigned long long)counters.polls,                                         //
                         "empty_polls", (unsigned long long)counters.empty_polls,                             //
                         "kernel_enters", (unsigned long long)counters.kernel_enters,                         //
                         "submissions", (unsigned long long)counters.submissions,                             //
                         "completions", (unsigned long long)counters.completions,                             //
                         "kernel_entries", (unsigned long long)counters.kernel_entries,                       //
                         "cancellations", (unsigned long long)counters.cancellations,                         //
                         "accepts", (unsigned long long)counters.accepts,                                     //
                         "requests", (unsigned long long)counters.requests,                                   //
                         "receive_rearms", (unsigned long long)counters.receive_rearms,                       //
                         "bytes_received", (unsigned long long)counters.bytes_received,                       //
                         "bytes_sent", (unsigned long long)counters.bytes_sent,                               //
                         "bytes_copied", (unsigned long long)counters.bytes_copied,                           //
                         "zero_copy_sends", (unsigned long long)counters.zero_copy_sends,                     //
                         "zero_copy_fallbacks", (unsigned long long)counters.zero_copy_fallbacks,             //
                         "copying_sends", (unsigned long long)counters.copying_sends,                         //
                         "file_reads_asynchronous", (unsigned long long)counters.file_reads_asynchronous,     //
                         "file_reads_blocking", (unsigned long long)counters.file_reads_blocking,             //
                         "bytes_read", (unsigned long long)counters.bytes_read,                               //
                         "file_window_overlaps", (unsigned long long)counters.file_window_overlaps,           //
                         "linger_resets", (unsigned long long)counters.linger_resets,                         //
                         "ready_passes", (unsigned long long)counters.ready_passes,                           //
                         "replied_dequeues", (unsigned long long)counters.replied_dequeues,                   //
                         "refused_requests", (unsigned long long)counters.refused_requests,                   //
                         "handshake_failures", (unsigned long long)counters.handshake_failures,               //
                         "authorizer_refusals", (unsigned long long)counters.authorizer_refusals,             //
                         "shed_connections", (unsigned long long)counters.shed_connections,                   //
                         "windows_unpinned", (unsigned long long)counters.windows_unpinned,                   //
                         "receive_slices_refused", (unsigned long long)counters.receive_slices_refused,       //
                         "receive_pool_buffers", (unsigned long long)counters.receive_pool_buffers,           //
                         "receive_pool_buffer_bytes", (unsigned long long)counters.receive_pool_buffer_bytes, //
                         "replies_timed_out", (unsigned long long)counters.replies_timed_out);
}

static PyObject* Server_get_event_loops(Server* self, [[maybe_unused]] void* closure) {
    return PyLong_FromSize_t(server_event_loops(self));
}

static PyObject* Server_get_backend(Server* self, [[maybe_unused]] void* closure) {
    return ucall_py_enum_to_object(&ucall_py_backend_enum, ucall_server_options(self->handle)->backend);
}

static PyObject* Server_get_cpu_class_ceiling(Server* self, [[maybe_unused]] void* closure) {
    return ucall_py_class_to_object(&ucall_py_cpu_class_enum, ucall_server_options(self->handle)->cpu_class_ceiling);
}

static PyObject* Server_get_addresses(Server* self, [[maybe_unused]] void* closure) {
    ucall_server_options_t const* const resolved = ucall_server_options(self->handle);
    PyObject* const addresses = PyTuple_New((Py_ssize_t)resolved->interfaces_count);
    for (size_t index = 0; addresses && index != resolved->interfaces_count; ++index) {
        ucall_bytes_view_t const bound = resolved->interfaces[index].address;
        PyObject* const address = PyUnicode_FromStringAndSize((char const*)bound.data, (Py_ssize_t)bound.length);
        if (!address) {
            Py_DECREF(addresses);
            return NULL;
        }
        PyTuple_SetItem(addresses, (Py_ssize_t)index, address);
    }
    return addresses;
}

static PyObject* Server_get_memory_domains(Server* self, [[maybe_unused]] void* closure) {
    ucall_server_options_t const* const resolved = ucall_server_options(self->handle);
    PyObject* const domains = PyTuple_New((Py_ssize_t)resolved->interfaces_count);
    for (size_t index = 0; domains && index != resolved->interfaces_count; ++index) {
        PyObject* const domain = PyLong_FromLong(resolved->interfaces[index].memory_domain);
        if (!domain) {
            Py_DECREF(domains);
            return NULL;
        }
        PyTuple_SetItem(domains, (Py_ssize_t)index, domain);
    }
    return domains;
}

static PyObject* Server_get_pooled_batch_endpoints(Server* self, [[maybe_unused]] void* closure) {
    PyObject* const endpoints = PyTuple_New(server_pooled_batch_endpoints_count(self));
    Py_ssize_t const count = self->endpoints ? PyList_Size(self->endpoints) : 0;
    for (Py_ssize_t index = 0, found = 0; endpoints && index != count; ++index) {
        PyObject* const endpoint = PyList_GetItem(self->endpoints, index);
        if (Py_IS_TYPE(endpoint, PooledBatchEndpointType)) PyTuple_SetItem(endpoints, found++, Py_NewRef(endpoint));
    }
    return endpoints;
}

static PyMethodDef Server_methods[] = {
    {"add_http_endpoint", (PyCFunction)(void (*)(void))Server_add_http_endpoint, ucall_py_method_flags_k,
     doc_Server_add_http_endpoint},
    {"add_http_pooled_batch_endpoint", (PyCFunction)(void (*)(void))Server_add_http_pooled_batch_endpoint,
     ucall_py_method_flags_k, doc_Server_add_http_pooled_batch_endpoint},
    {"add_http_local_batch_endpoint", (PyCFunction)(void (*)(void))Server_add_http_local_batch_endpoint,
     ucall_py_method_flags_k, doc_Server_add_http_local_batch_endpoint},
    {"get", (PyCFunction)(void (*)(void))Server_get, ucall_py_method_flags_k, doc_Server_get},
    {"post", (PyCFunction)(void (*)(void))Server_post, ucall_py_method_flags_k, doc_Server_post},
    {"put", (PyCFunction)(void (*)(void))Server_put, ucall_py_method_flags_k, doc_Server_put},
    {"delete", (PyCFunction)(void (*)(void))Server_delete, ucall_py_method_flags_k, doc_Server_delete},
    {"patch", (PyCFunction)(void (*)(void))Server_patch, ucall_py_method_flags_k, doc_Server_patch},
    {"take_call", (PyCFunction)(void (*)(void))Server_take_call, ucall_py_method_flags_k, doc_Server_take_call},
    {"take_calls", (PyCFunction)(void (*)(void))Server_take_calls, ucall_py_method_flags_k, doc_Server_take_calls},
    {"take_pooled_batch", (PyCFunction)(void (*)(void))Server_take_pooled_batch, ucall_py_method_flags_k,
     doc_Server_take_pooled_batch},
    {"take_pooled_batches", (PyCFunction)Server_take_pooled_batches, METH_O, doc_Server_take_pooled_batches},
    {"request_verb", (PyCFunction)Server_request_verb, METH_O, doc_Server_request_verb},
    {"request_path", (PyCFunction)Server_request_path, METH_O, doc_Server_request_path},
    {"request_query", (PyCFunction)Server_request_query, METH_O, doc_Server_request_query},
    {"request_query_parameter", (PyCFunction)(void (*)(void))Server_request_query_parameter, ucall_py_method_flags_k,
     doc_Server_request_query_parameter},
    {"request_path_parameter", (PyCFunction)(void (*)(void))Server_request_path_parameter, ucall_py_method_flags_k,
     doc_Server_request_path_parameter},
    {"request_path_segments", (PyCFunction)Server_request_path_segments, METH_O, doc_Server_request_path_segments},
    {"request_header", (PyCFunction)(void (*)(void))Server_request_header, ucall_py_method_flags_k,
     doc_Server_request_header},
    {"request_fields", (PyCFunction)Server_request_fields, METH_O, doc_Server_request_fields},
    {"request_peer", (PyCFunction)Server_request_peer, METH_O, doc_Server_request_peer},
    {"request_body", (PyCFunction)Server_request_body, METH_O, doc_Server_request_body},
    {"request_body_chunks", (PyCFunction)Server_request_body_chunks, METH_O, doc_Server_request_body_chunks},
    {"request_parts", (PyCFunction)Server_request_parts, METH_O, doc_Server_request_parts},
    {"reply_content", (PyCFunction)(void (*)(void))Server_reply_content, ucall_py_method_flags_k,
     doc_Server_reply_content},
    {"reply_error", (PyCFunction)(void (*)(void))Server_reply_error, ucall_py_method_flags_k, doc_Server_reply_error},
    {"reply_vectored", (PyCFunction)(void (*)(void))Server_reply_vectored, ucall_py_method_flags_k,
     doc_Server_reply_vectored},
    {"reply_begin", (PyCFunction)(void (*)(void))Server_reply_begin, ucall_py_method_flags_k, doc_Server_reply_begin},
    {"reply_append", (PyCFunction)(void (*)(void))Server_reply_append, ucall_py_method_flags_k,
     doc_Server_reply_append},
    {"reply_end", (PyCFunction)Server_reply_end, METH_O, doc_Server_reply_end},
    {"release", (PyCFunction)Server_release, METH_O, doc_Server_release},
    {"run", (PyCFunction)Server_run, METH_NOARGS, doc_Server_run},
    {"stop", (PyCFunction)Server_stop, METH_NOARGS, doc_Server_stop},
    {"close", (PyCFunction)Server_close, METH_NOARGS, doc_Server_close},
    {"__enter__", (PyCFunction)Server_enter, METH_NOARGS, NULL},
    {"__exit__", (PyCFunction)(void (*)(void))Server_exit, ucall_py_method_flags_k, NULL},
    {"event_loop_statistics", (PyCFunction)(void (*)(void))Server_event_loop_statistics, ucall_py_method_flags_k,
     doc_Server_event_loop_statistics},
    {"batch_endpoint_statistics", (PyCFunction)Server_batch_endpoint_statistics, METH_O,
     doc_Server_batch_endpoint_statistics},
    {NULL, NULL, 0, NULL},
};

static PyGetSetDef Server_getset[] = {
    {"event_loops", (getter)Server_get_event_loops, NULL, "Resolved loops, each needing one polling thread.", NULL},
    {"backend", (getter)Server_get_backend, NULL, "The I/O implementation initialization chose.", NULL},
    {"cpu_class_ceiling", (getter)Server_get_cpu_class_ceiling, NULL,
     "The CPU kernels initialization chose under the ceiling.", NULL},
    {"addresses", (getter)Server_get_addresses, NULL, "The resolved \"host:port\" of each interface.", NULL},
    {"memory_domains", (getter)Server_get_memory_domains, NULL,
     "The NUMA node each interface's device is tied to, or -1.", NULL},
    {"pooled_batch_endpoints", (getter)Server_get_pooled_batch_endpoints, NULL,
     "Pooled batch endpoints, each needing a polling owner.", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

ucall_server_t ucall_py_server_handle(PyObject* server) { return ((Server*)server)->handle; }

static PyType_Slot Server_slots[] = {
    {Py_tp_doc, (void*)doc_Server},
    {Py_tp_new, (void*)Server_new},
    {Py_tp_traverse, (void*)Server_traverse},
    {Py_tp_clear, (void*)Server_clear},
    {Py_tp_finalize, (void*)Server_finalize},
    {Py_tp_dealloc, (void*)Server_dealloc},
    {Py_tp_methods, Server_methods},
    {Py_tp_getset, Server_getset},
    {0, NULL},
};

PyType_Spec ServerSpec = {
    .name = "ucall.Server",
    .basicsize = sizeof(Server),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = Server_slots,
};

PyTypeObject* ServerType = NULL;

#pragma endregion Server
