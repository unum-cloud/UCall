/**
 *  @file python/lib.c
 *  @author Ash Vardanian
 *  @date January 30, 2023
 *  @brief The module glue of `ucall.lib`: argument parsing, enum mirrors, errors and `PyInit_lib`.
 */
#include "lib.h"

#pragma region Arguments

/** Binds keyword @p name to its slot at or after @p first, refusing unknown and repeated names. */
static int bind_keyword(char const* verb, PyObject* name, PyObject* value, Py_ssize_t first,
                        ucall_py_argument_t const* arguments, size_t count) {
    size_t position = (size_t)first;
    while (position != count && PyUnicode_CompareWithASCIIString(name, arguments[position].name) != 0) ++position;
    if (position == count) {
        PyErr_Format(PyExc_TypeError, "%s() got an unexpected keyword argument %R", verb, name);
        return -1;
    }
    if (*arguments[position].value) {
        PyErr_Format(PyExc_TypeError, "%s() got multiple values for argument '%s'", verb, arguments[position].name);
        return -1;
    }
    *arguments[position].value = value;
    return 0;
}

/** Empties every slot, refusing past @p positional_max positional values the caller binds. */
static int check_positional(char const* verb, Py_ssize_t values_count, Py_ssize_t positional_max,
                            ucall_py_argument_t const* arguments, size_t count) {
    if (values_count > positional_max) {
        PyErr_Format(PyExc_TypeError, "%s() takes at most %zd positional arguments, received %zd", verb, positional_max,
                     values_count);
        return -1;
    }
    for (size_t position = 0; position != count; ++position) *arguments[position].value = NULL;
    return 0;
}

static int check_required(char const* verb, Py_ssize_t required, ucall_py_argument_t const* arguments) {
    for (Py_ssize_t position = 0; position != required; ++position)
        if (!*arguments[position].value) {
            PyErr_Format(PyExc_TypeError, "%s() missing required argument '%s'", verb, arguments[position].name);
            return -1;
        }
    return 0;
}

int ucall_py_parse_fast(char const* verb, PyObject* const* values, Py_ssize_t values_count, PyObject* names,
                        Py_ssize_t required, Py_ssize_t positional_max, ucall_py_argument_t const* arguments,
                        size_t count) {
    Py_ssize_t const positional_count = PyVectorcall_NARGS(values_count);
    if (check_positional(verb, positional_count, positional_max, arguments, count) != 0) return -1;
    for (Py_ssize_t position = 0; position != positional_count; ++position)
        *arguments[position].value = values[position];
    Py_ssize_t const names_count = names ? PyTuple_Size(names) : 0;
    for (Py_ssize_t index = 0; index != names_count; ++index)
        if (bind_keyword(verb, PyTuple_GetItem(names, index), values[positional_count + index], required, arguments,
                         count) != 0)
            return -1;
    return check_required(verb, required, arguments);
}

int ucall_py_parse_tuple(char const* verb, PyObject* positional, PyObject* keywords, Py_ssize_t required,
                         Py_ssize_t positional_max, ucall_py_argument_t const* arguments, size_t count) {
    Py_ssize_t const positional_count = positional ? PyTuple_Size(positional) : 0;
    if (check_positional(verb, positional_count, positional_max, arguments, count) != 0) return -1;
    for (Py_ssize_t position = 0; position != positional_count; ++position)
        *arguments[position].value = PyTuple_GetItem(positional, position);
    Py_ssize_t cursor = 0;
    PyObject *name = NULL, *value = NULL;
    while (keywords && PyDict_Next(keywords, &cursor, &name, &value))
        if (bind_keyword(verb, name, value, required, arguments, count) != 0) return -1;
    return check_required(verb, required, arguments);
}

int ucall_py_size_from_object(PyObject* object, char const* field, size_t* output) {
    if (!object) return 0;
    if (!PyLong_Check(object)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name) PyErr_Format(PyExc_TypeError, "'%s' must be a non-negative int, got %U", field, type_name);
        Py_XDECREF(type_name);
        return -1;
    }
    size_t const value = PyLong_AsSize_t(object);
    if (value == (size_t)-1 && PyErr_Occurred()) return -1;
    *output = value;
    return 0;
}

int ucall_py_text_from_object(PyObject* object, char const* field, ucall_bytes_view_t* view) {
    if (PyUnicode_Check(object)) {
        Py_ssize_t length = 0;
        char const* data = PyUnicode_AsUTF8AndSize(object, &length);
        if (!data) return -1;
        view->data = (ucall_byte_t const*)data;
        view->length = (size_t)length;
        return 0;
    }
    if (PyBytes_Check(object)) {
        view->data = (ucall_byte_t const*)PyBytes_AsString(object);
        view->length = (size_t)PyBytes_Size(object);
        return 0;
    }
    PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
    if (type_name) PyErr_Format(PyExc_TypeError, "'%s' must be str or bytes, got %U", field, type_name);
    Py_XDECREF(type_name);
    return -1;
}

int ucall_py_key_from_object(PyObject* object, char const* field, ucall_noise_key_t key) {
    if (!PyBytes_Check(object) || PyBytes_Size(object) != (Py_ssize_t)sizeof(ucall_noise_key_t)) {
        PyErr_Format(PyExc_ValueError, "'%s' must be %zu bytes", field, sizeof(ucall_noise_key_t));
        return -1;
    }
    memcpy(key, PyBytes_AsString(object), sizeof(ucall_noise_key_t));
    return 0;
}

void ucall_py_header_lines_release(ucall_py_header_lines_t* lines) {
    PyMem_Free(lines->views);
    Py_CLEAR(lines->sequence);
    lines->views = NULL;
    lines->count = 0;
}

int ucall_py_header_lines_from_object(PyObject* object, ucall_py_header_lines_t* lines) {
    lines->sequence = NULL;
    lines->views = NULL;
    lines->count = 0;
    if (!object) return 0;
    // A snapshot, so the caller mutating its list cannot free a line the views still read.
    lines->sequence = PySequence_Tuple(object);
    if (!lines->sequence) return -1;
    Py_ssize_t const count = PyTuple_Size(lines->sequence);
    if (!count) return 0;
    lines->views = PyMem_Calloc((size_t)count, sizeof(ucall_bytes_view_t));
    if (!lines->views) {
        ucall_py_header_lines_release(lines);
        PyErr_NoMemory();
        return -1;
    }
    lines->count = (size_t)count;
    for (Py_ssize_t index = 0; index != count; ++index)
        if (ucall_py_text_from_object(PyTuple_GetItem(lines->sequence, index), "headers", &lines->views[index]) != 0) {
            ucall_py_header_lines_release(lines);
            return -1;
        }
    return 0;
}

PyObject* ucall_py_type_name(PyTypeObject* type) {
    PyObject* const qualname = PyType_GetQualName(type);
    if (!qualname) return NULL;
    PyObject* const module = PyObject_GetAttrString((PyObject*)type, "__module__");
    if (!module) PyErr_Clear();
    PyObject* const name = module && PyUnicode_Check(module) &&
                                   PyUnicode_CompareWithASCIIString(module, "builtins") != 0
                               ? PyUnicode_FromFormat("%U.%U", module, qualname)
                               : Py_NewRef(qualname);
    Py_XDECREF(module);
    Py_DECREF(qualname);
    return name;
}

PyObject* ucall_py_text_to_object(ucall_bytes_view_t view) {
    return PyUnicode_DecodeUTF8((char const*)view.data, (Py_ssize_t)view.length, "surrogateescape");
}

PyObject* ucall_py_get_optional(PyObject* self, void* closure) {
    PyObject* const value = *(PyObject**)((char*)self + (size_t)closure);
    return Py_NewRef(value ? value : Py_None);
}

#pragma endregion Arguments

#pragma region Enums and Errors

/** The C spelling of @p value, or NULL for a gap between named values, spelled "unrecognized". */
static char const* enum_spelling(ucall_py_enum_mirror_t const* mirror, long value) {
    if (value < mirror->first || value > mirror->last) return NULL;
    char const* const spelled = mirror->spell((int)value);
    return strcmp(spelled, "unrecognized") == 0 ? NULL : spelled;
}

static int enum_register(PyObject* module, PyObject* int_enum, PyObject* keywords, ucall_py_enum_mirror_t* mirror) {
    PyObject* members = PyDict_New();
    for (long value = mirror->first; members && value <= mirror->last; ++value) {
        char const* const spelled = enum_spelling(mirror, value);
        if (!spelled) continue;
        // The member name upper-cases the C spelling, "out-of-memory" becoming "OUT_OF_MEMORY"
        char member[32];
        size_t length = 0;
        for (; spelled[length] && length + 1 != sizeof(member); ++length) {
            char const letter = spelled[length];
            member[length] = letter == '-' ? '_' : letter >= 'a' && letter <= 'z' ? (char)(letter - 'a' + 'A') : letter;
        }
        member[length] = '\0';
        PyObject* const number = PyLong_FromLong(value);
        if (!number || PyDict_SetItemString(members, member, number) != 0) Py_CLEAR(members);
        Py_XDECREF(number);
    }
    PyObject* const arguments = members ? Py_BuildValue("(sO)", mirror->name, members) : NULL;
    mirror->type = arguments ? PyObject_Call(int_enum, arguments, keywords) : NULL;
    Py_XDECREF(arguments);
    Py_XDECREF(members);
    PyObject* const doc = mirror->type ? PyUnicode_FromString(mirror->doc) : NULL;
    int const documented = doc ? PyObject_SetAttrString(mirror->type, "__doc__", doc) : -1;
    Py_XDECREF(doc);
    return documented == 0 ? PyModule_AddObjectRef(module, mirror->name, mirror->type) : -1;
}

int ucall_py_enums_register(PyObject* module) {
    ucall_py_enum_mirror_t* const mirrors[] = {
        &ucall_py_status_enum,       &ucall_py_backend_enum,     &ucall_py_cpu_class_enum, &ucall_py_security_enum,
        &ucall_py_key_exchange_enum, &ucall_py_send_policy_enum, &ucall_py_verb_enum,      &ucall_py_body_delivery_enum,
        &ucall_py_log_level_enum,    &ucall_py_log_format_enum};
    PyObject* const enum_module = PyImport_ImportModule("enum");
    PyObject* const int_enum = enum_module ? PyObject_GetAttrString(enum_module, "IntEnum") : NULL;
    PyObject* const keywords = int_enum ? Py_BuildValue("{ss}", "module", "ucall") : NULL;
    int registered = keywords ? 0 : -1;
    for (size_t row = 0; registered == 0 && row != sizeof(mirrors) / sizeof(mirrors[0]); ++row)
        registered = enum_register(module, int_enum, keywords, mirrors[row]);
    Py_XDECREF(keywords);
    Py_XDECREF(int_enum);
    Py_XDECREF(enum_module);
    return registered;
}

int ucall_py_enum_from_object(PyObject* object, char const* field, ucall_py_enum_mirror_t const* mirror, int* value) {
    if (!object) return 0;
    if (!PyLong_Check(object) || PyBool_Check(object)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(object));
        if (type_name) PyErr_Format(PyExc_TypeError, "'%s' takes a ucall.%s, got %U", field, mirror->name, type_name);
        Py_XDECREF(type_name);
        return -1;
    }
    int overflow = 0;
    long const read = PyLong_AsLongAndOverflow(object, &overflow);
    if (read == -1 && PyErr_Occurred()) return -1;
    if (overflow || read < INT_MIN || read > INT_MAX)
        return PyErr_Format(PyExc_OverflowError, "the '%s' option is past a C int", field), -1;
    *value = (int)read;
    return 0;
}

PyObject* ucall_py_enum_to_object(ucall_py_enum_mirror_t const* mirror, long value) {
    PyObject* const number = PyLong_FromLong(value);
    if (!number || !enum_spelling(mirror, value)) return number;
    PyObject* const member = PyObject_Vectorcall(mirror->type, &number, 1, NULL);
    Py_DECREF(number);
    return member;
}

int ucall_py_class_from_object(PyObject* object, char const* field, ucall_py_enum_mirror_t const* classes, int* value) {
    *value = 0;
    if (!object || object == Py_None) return 0;
    return ucall_py_enum_from_object(object, field, classes, value);
}

PyObject* ucall_py_class_to_object(ucall_py_enum_mirror_t const* classes, int value) {
    return value ? ucall_py_enum_to_object(classes, value) : Py_NewRef(Py_None);
}

PyObject* ucall_py_raise_status(ucall_status_t status, char const* message) {
    PyObject* const member = ucall_py_enum_to_object(&ucall_py_status_enum, (long)status);
    PyObject* const text = member ? PyUnicode_FromString(message ? message : ucall_status_name(status)) : NULL;
    PyObject* const type = ucall_py_status_error_type(status);
    PyObject* const error = text ? PyObject_CallFunctionObjArgs(type, member, text, NULL) : NULL;
    if (error) PyErr_SetObject(type, error);
    Py_XDECREF(error);
    Py_XDECREF(text);
    Py_XDECREF(member);
    return NULL;
}

int ucall_py_raise_outcome(ucall_outcome_t const* outcome) {
    if (outcome->status == ucall_status_success_k) return 0;
    ucall_py_raise_status(outcome->status, outcome->message);
    return -1;
}

void ucall_py_report_handler_failure(PyObject* handler) {
    if (PyErr_ExceptionMatches(PyExc_KeyboardInterrupt)) {
        PyErr_Clear();
        PyErr_SetInterrupt();
        return;
    }
    PyErr_WriteUnraisable(handler);
}

void ucall_py_log(ucall_log_level_t level, ucall_bytes_view_t line, void* context) {
    PyGILState_STATE const state = PyGILState_Ensure();
    // A line may come from a reply inside a deallocation while an exception unwinds,
    // which must survive it.
    PyObject* const pending = PyErr_GetRaisedException();
    PyObject* const callback = (PyObject*)context;
    PyObject* const severity = ucall_py_enum_to_object(&ucall_py_log_level_enum, (long)level);
    PyObject* const text = severity ? ucall_py_text_to_object(line) : NULL;
    PyObject* const result = text ? PyObject_CallFunctionObjArgs(callback, severity, text, NULL) : NULL;
    if (!result) ucall_py_report_handler_failure(callback);
    Py_XDECREF(result);
    Py_XDECREF(text);
    Py_XDECREF(severity);
    PyErr_SetRaisedException(pending);
    PyGILState_Release(state);
}

int ucall_py_log_from_objects(PyObject* callback, PyObject* level, PyObject* format, ucall_log_t* log) {
    int level_value = ucall_log_level_debug_k, format_value = ucall_log_format_human_k;
    if (ucall_py_enum_from_object(level, "log_level", &ucall_py_log_level_enum, &level_value) != 0 ||
        ucall_py_enum_from_object(format, "log_format", &ucall_py_log_format_enum, &format_value) != 0)
        return -1;
    if (callback == Py_None) callback = NULL;
    if (callback && !PyCallable_Check(callback)) {
        PyObject* const type_name = ucall_py_type_name(Py_TYPE(callback));
        if (type_name) PyErr_Format(PyExc_TypeError, "'log' must be callable, got %U", type_name);
        Py_XDECREF(type_name);
        return -1;
    }
    // Written even without a callback, so the library refuses a level or a format it lacks.
    *log = (ucall_log_t) {callback ? ucall_py_log : NULL, callback, (ucall_log_format_t)format_value,
                          (ucall_log_level_t)level_value};
    return 0;
}

#pragma endregion Enums and Errors

#pragma region Module

static char const doc_version[] =                                                            //
    "version()\n"                                                                            //
    "\n"                                                                                     //
    "Calls `ucall_version_name`, the linked library's version, candidate suffix included.\n" //
    "\n"                                                                                     //
    "Example:\n"                                                                             //
    "  >>> ucall.version()\n"                                                                //
    "  '1.0.0-rc.1'";

static PyObject* api_version([[maybe_unused]] PyObject* module, [[maybe_unused]] PyObject* unused) {
    return PyUnicode_FromString(ucall_version_name());
}

static PyMethodDef module_methods[] = {
    {"version", api_version, METH_NOARGS, doc_version},
    {NULL, NULL, 0, NULL},
};

PyObject* ucall_py_json_dumps = NULL;

static char const doc_module[] =                                                                         //
    "Native HTTP and Noise networking with caller-owned polling and request batching.\n"                 //
    "\n"                                                                                                 //
    "A `Server` answers on one or more `Interface`s, and a `Client` calls other servers. Neither\n"      //
    "starts a thread: the application polls each event loop with `Server.take_calls`, drains each\n"     //
    "`PooledBatchEndpoint` with `Server.take_pooled_batches`, and drives each `Client` from the\n"       //
    "thread that made it. Handlers registered with `Server.get` and its siblings bind typed\n"           //
    "parameters from the path, the query and a JSON body, and what they return becomes the reply.\n"     //
    "\n"                                                                                                 //
    "Example:\n"                                                                                         //
    "  >>> import concurrent.futures, ucall\n"                                                           //
    "  >>> server = ucall.Server(ucall.Interface(\"127.0.0.1:0\"))\n"                                    //
    "  >>> @server.get(\"/sum\")\n"                                                                      //
    "  ... def sum(a: int, b: int):\n"                                                                   //
    "  ...     return a + b\n"                                                                           //
    "  >>> with concurrent.futures.ThreadPoolExecutor(max_workers=server.event_loops) as pool:\n"        //
    "  ...     polling = [pool.submit(server.take_calls, loop) for loop in range(server.event_loops)]\n" //
    "  ...     client = ucall.Client(max_concurrent_connections=1)\n"                                    //
    "  ...     print(bytes(client.get(f\"http://{server.addresses[0]}/sum?a=1&b=2\").body))\n"           //
    "  ...     server.stop()\n"                                                                          //
    "  b'3'";

/** Every type the module makes and its name there; a nameless row stays internal. */
static struct {

    /** The attribute the type answers to on the module, or NULL to leave it unnamed. */
    char const* name;

    /** Where the type lands once made. */
    PyTypeObject** type;

    /** What the type is made from. */
    PyType_Spec* spec;

    /** The base class, or NULL for @c object. */
    PyObject** base;
} const module_types[] = {
    {"Error", &ErrorType, &ErrorSpec, &PyExc_RuntimeError},
    {"Interface", &InterfaceType, &InterfaceSpec, NULL},
    {"Metrics", &MetricsType, &MetricsSpec, NULL},
    {"Server", &ServerType, &ServerSpec, NULL},
    {"Request", &RequestType, &RequestSpec, NULL},
    {"RequestPart", &RequestPartType, &RequestPartSpec, NULL},
    {"BodyChunks", &BodyChunksType, &BodyChunksSpec, NULL},
    {"File", &FileType, &FileSpec, NULL},
    {"Path", &PathType, &PathSpec, NULL},
    {"Memory", &MemoryType, &MemorySpec, NULL},
    {"Deferred", &DeferredType, &DeferredSpec, NULL},
    {"ReplyStream", &ReplyStreamType, &ReplyStreamSpec, NULL},
    {"PooledBatchEndpoint", &PooledBatchEndpointType, &PooledBatchEndpointSpec, NULL},
    {"LocalBatchEndpoint", &LocalBatchEndpointType, &LocalBatchEndpointSpec, NULL},
    {"Client", &ClientType, &ClientSpec, NULL},
    {"Completed", &CompletedType, &CompletedSpec, NULL},
    {"Response", &ResponseType, &ResponseSpec, NULL},
    {"ResponseBodyChunks", &ResponseBodyChunksType, &ResponseBodyChunksSpec, NULL},
    {NULL, &EndpointType, &EndpointSpec, NULL},
    {NULL, &RequestBytesType, &RequestBytesSpec, NULL},
    {NULL, &ResponseBytesType, &ResponseBytesSpec, NULL},
};

/** The module, named as the extension is built, so @c lib.__name__ agrees with its file. */
static PyModuleDef module_definition = {
    PyModuleDef_HEAD_INIT,
    .m_name = "ucall.lib",
    .m_doc = doc_module,
    .m_size = -1,
};

/** Imports @c json.dumps once, for the replies and client calls yyjson cannot write. */
static int json_import(void) {
    PyObject* const json = PyImport_ImportModule("json");
    if (!json) return -1;
    ucall_py_json_dumps = PyObject_GetAttrString(json, "dumps");
    Py_DECREF(json);
    return ucall_py_json_dumps ? 0 : -1;
}

PyMODINIT_FUNC PyInit_lib(void) {
    if (json_import() != 0) return NULL;

    PyObject* const module = PyModule_Create(&module_definition);
    if (!module) return NULL;
    // Module-level objects are written here, before anyone imports the module, and only read after.
    if (ucall_py_module_without_lock(module) < 0) goto failed;
    for (size_t type_index = 0; type_index != sizeof(module_types) / sizeof(module_types[0]); ++type_index) {
        PyObject** const base = module_types[type_index].base;
        PyObject* const type = PyType_FromModuleAndSpec(module, module_types[type_index].spec, base ? *base : NULL);
        if (!type) goto failed;
        *module_types[type_index].type = (PyTypeObject*)type;
        char const* const name = module_types[type_index].name;
        if (name && PyModule_AddObjectRef(module, name, type) < 0) goto failed;
    }
    if (ucall_py_enums_register(module) < 0 || ucall_py_errors_register(module) < 0 ||
        PyModule_AddFunctions(module, ucall_py_noise_methods) < 0 ||
        PyModule_AddFunctions(module, module_methods) < 0 ||
        PyModule_AddStringConstant(module, "__version__", ucall_version_name()) < 0 ||
        PyModule_AddStringConstant(module, "DEFAULT_ADDRESS", ucall_py_default_address_k) < 0)
        goto failed;
    return module;

failed:
    Py_DECREF(module);
    return NULL;
}

#pragma endregion Module
