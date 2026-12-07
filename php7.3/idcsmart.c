/*
 * idcsmart.c — PHP 7.3 extension (ARM64 port)
 *
 * Reconstructed from the x86-64 build (idcsmart.so, GCC 4.8.5, PHP 7.3 NTS,
 * ZEND_MODULE_API_NO=20180731). The module hooks a set of built-in PHP
 * functions at MINIT time and rewrites license-related URLs / keys at runtime.
 *
 * This file is a direct adaptation of the 7.4 reconstruction; the only
 * behavioral difference in the 7.3 build is that `zend_memnstr` is used
 * (its definition is identical across 7.3/7.4 headers) and `zend_memnstr_ex`
 * is emitted as a plain external call for long haystacks, matching the
 * original /73so/idcsmart.so binary.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "ext/standard/php_string.h"
#include "Zend/zend_operators.h"
#include "Zend/zend_string.h"
#include "Zend/zend_hash.h"
#include "Zend/zend_API.h"

#include <string.h>

#ifndef CURLOPT_URL
#define CURLOPT_URL 10002
#endif

#define PHP_IDCSMART_VERSION "0.3.1"

/* ------------------------------------------------------------------ */
/* module globals (plain static struct — the module entry advertises   */
/* globals_size = 0, exactly like the original build)                  */
/* ------------------------------------------------------------------ */

typedef struct {
	char *app;
	char *url;
} zend_idcsmart_globals;

static zend_idcsmart_globals idcsmart_globals;

#define IDCSMART_G(v) idcsmart_globals.v

PHP_INI_BEGIN()
	STD_PHP_INI_ENTRY("idcsmart.app", "", PHP_INI_ALL, OnUpdateString, app, zend_idcsmart_globals, idcsmart_globals)
	STD_PHP_INI_ENTRY("idcsmart.url", "", PHP_INI_ALL, OnUpdateString, url, zend_idcsmart_globals, idcsmart_globals)
PHP_INI_END()

/* ------------------------------------------------------------------ */
/* static configuration                                                */
/* ------------------------------------------------------------------ */

static const char *block_url = "https://license.soft13.idcsmart.com/app/api/sync_authorize";
static const char *market_url = "https://my.idcsmart.com/";
static const char *auth_url = "https://license.soft13.idcsmart.com/";

static const char *public_key_needle =
	"I7DqL4MaiT6vibgEzH3EUFuBCRg3cXqCplJlk13PPbKMWMYsrc5cz7+k08kgTpD4";

static const char *public_key =
	"-----BEGIN PUBLIC KEY-----\n"
	"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvI00BCMWGmpDaMiiWfg1VAHAv\n"
	"FMMhwFN8v/zfeGllClzuR2SOwBafKEWxIs/XW7yhyciuq4BHDfDPzFKyaiGeuUWV\n"
	"CrKXTS1j3E6b8WJEBt3TV38O50f0hZ9OTtIcWdy2vg3o4IhRpdK1Duy3xeGQLFCB\n"
	"KrWUjlUqzS4J1sTncwIDAQAB\n"
	"-----END PUBLIC KEY-----";

static const char *module_name = "idcsmxart";

static const char error_key_needle[] =
	"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDg6DKmQVwkQCzKcFYb0BBW7N2f"
	"I7DqL4MaiT6vibgEzH3EUFuBCRg3cXqCplJlk13PPbKMWMYsrc5cz7+k08kgTpD4";

static char license_url_buf[22];
static char *license_url;

/* saved original handlers */
static zif_handler ori_json_decode;
static zif_handler ori_openssl_pkey_get_public;
static zif_handler ori_curl_setopt;
static zif_handler ori_curl_setopt_array;
static zif_handler ori_curl_getinfo;
static zif_handler ori_get_loaded_extensions;
static zif_handler ori_extension_loaded;
static zif_handler ori_file_get_contents;
static zif_handler ori_stream_socket_client;

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void php_override_func(const char *name, zif_handler handler, zif_handler *old)
{
	zval *zv = zend_hash_str_find(CG(function_table), name, strlen(name));

	if (zv) {
		zend_function *f = Z_PTR_P(zv);

		if (old) {
			*old = f->internal_function.handler;
		}
		f->internal_function.handler = handler;
	}
}

/* rewrite a URL that starts with auth_url / market_url so that it points at
 * license_url instead; returns the new zend_string or NULL if untouched */
static zend_string *rewrite_url(const char *s, size_t len)
{
	size_t base;

	if (strncmp(s, auth_url, strlen(auth_url)) == 0) {
		base = strlen(auth_url);
	} else if (strncmp(s, market_url, strlen(market_url)) == 0) {
		base = strlen(market_url);
	} else {
		return NULL;
	}

	{
		size_t n = strlen(license_url) - base + len + 1;
		char *buf = emalloc(n);
		char *p = stpcpy(buf, license_url);
		zend_string *ret;

		strcpy(p, s + base);
		ret = zend_string_init(buf, strlen(buf), 0);
		efree(buf);
		return ret;
	}
}

/* ------------------------------------------------------------------ */
/* hooked functions                                                    */
/* ------------------------------------------------------------------ */

PHP_FUNCTION(my_openssl_pkey_get_public)
{
	zval *cert;
	const char *found;
	const char *founderr = NULL;

	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_ZVAL(cert)
	ZEND_PARSE_PARAMETERS_END();

	if (Z_TYPE_P(cert) == IS_STRING) {
		found = zend_memnstr(Z_STRVAL_P(cert), error_key_needle, sizeof(error_key_needle) - 1,
			Z_STRVAL_P(cert) + Z_STRLEN_P(cert));
		if (found) {
			founderr = found;
		}
		found = zend_memnstr(Z_STRVAL_P(cert), public_key_needle, strlen(public_key_needle),
			Z_STRVAL_P(cert) + Z_STRLEN_P(cert));
		if (found && !founderr) {
			zval_ptr_dtor(cert);
			ZVAL_STR(cert, zend_string_init(public_key, strlen(public_key), 0));
		}
	}

	ori_openssl_pkey_get_public(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

PHP_FUNCTION(my_json_decode)
{
	zval retval;

	ZVAL_UNDEF(&retval);
	ori_json_decode(execute_data, &retval);

	if (Z_TYPE(retval) == IS_ARRAY) {
		if (strlen(IDCSMART_G(app)) > 1) {
			zval parts;
			zend_string *sep, *tok;

			array_init(&parts);
			sep = zend_string_init(",", 1, 0);
			tok = zend_string_init(IDCSMART_G(app), strlen(IDCSMART_G(app)), 0);
			php_explode(sep, tok, &parts, -1);

			if (zend_hash_num_elements(Z_ARRVAL(parts)) != 0) {
				if (zend_hash_str_exists(Z_ARRVAL(retval), "system_token", sizeof("system_token") - 1)
					&& zend_hash_str_exists(Z_ARRVAL(retval), "install_version", sizeof("install_version") - 1)) {
					zval *app = zend_hash_str_find(Z_ARRVAL(retval), "app", sizeof("app") - 1);

					if (app && Z_TYPE_P(app) == IS_ARRAY) {
						zval *item;

						ZEND_HASH_FOREACH_VAL(Z_ARRVAL(parts), item) {
							if (Z_TYPE_P(item) == IS_STRING && Z_STRLEN_P(item) > 1) {
								add_next_index_stringl(app, Z_STRVAL_P(item), Z_STRLEN_P(item));
							}
						} ZEND_HASH_FOREACH_END();
					}
				}
			}

			zend_string_release(sep);
			zend_string_release(tok);
			zval_ptr_dtor(&parts);
		}
	}

	if (Z_TYPE(retval) == IS_REFERENCE) {
		ZVAL_COPY(return_value, Z_REFVAL(retval));
		zval_ptr_dtor(&retval);
	} else {
		ZVAL_COPY_VALUE(return_value, &retval);
	}
}

PHP_FUNCTION(my_extension_loaded)
{
	zend_string *name;

	ori_extension_loaded(INTERNAL_FUNCTION_PARAM_PASSTHRU);

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "S", &name) == FAILURE) {
		return;
	}

	if (strncmp(ZSTR_VAL(name), module_name, strlen(module_name)) == 0) {
		ZVAL_FALSE(return_value);
	}
}

PHP_FUNCTION(my_curl_getinfo)
{
	zval retval;

	ZVAL_UNDEF(&retval);
	ori_curl_getinfo(execute_data, &retval);

	if (ZEND_NUM_ARGS() > 1) {
		goto done;
	}

	if (Z_TYPE(retval) == IS_ARRAY) {
		zval *url = zend_hash_str_find(Z_ARRVAL(retval), "url", sizeof("url") - 1);

		if (url && Z_TYPE_P(url) == IS_STRING) {
			if (strncmp(Z_STRVAL_P(url), license_url, strlen(license_url)) == 0) {
				size_t n = strlen(auth_url) - strlen(license_url) + Z_STRLEN_P(url) + 1;
				char *buf = emalloc(n);
				char *p = stpcpy(buf, auth_url);

				strcpy(p, Z_STRVAL_P(url) + strlen(license_url));
				zval_ptr_dtor(url);
				ZVAL_STR(url, zend_string_init(buf, strlen(buf), 0));
				efree(buf);
			}
		}
	}

done:
	if (Z_TYPE(retval) == IS_REFERENCE) {
		ZVAL_COPY(return_value, Z_REFVAL(retval));
		zval_ptr_dtor(&retval);
	} else {
		ZVAL_COPY_VALUE(return_value, &retval);
	}
}

PHP_FUNCTION(my_curl_setopt)
{
	zval *zid, *zvalue;
	zend_long option;

	ZEND_PARSE_PARAMETERS_START(3, 3)
		Z_PARAM_RESOURCE(zid)
		Z_PARAM_LONG(option)
		Z_PARAM_ZVAL(zvalue)
	ZEND_PARSE_PARAMETERS_END();

	if (option == CURLOPT_URL && Z_TYPE_P(zvalue) == IS_STRING) {
		zend_string *s = rewrite_url(Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue));

		if (s) {
			zval_ptr_dtor(zvalue);
			ZVAL_STR(zvalue, s);
		}
	}

	ori_curl_setopt(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

PHP_FUNCTION(my_curl_setopt_array)
{
	zval *zid, *zoptions;

	ZEND_PARSE_PARAMETERS_START(2, 2)
		Z_PARAM_RESOURCE(zid)
		Z_PARAM_ARRAY(zoptions)
	ZEND_PARSE_PARAMETERS_END();

	if (zend_hash_num_elements(Z_ARRVAL_P(zoptions)) != 0) {
		zval *zvalue = zend_hash_index_find(Z_ARRVAL_P(zoptions), CURLOPT_URL);

		if (zvalue && Z_TYPE_P(zvalue) == IS_STRING) {
			zend_string *s = rewrite_url(Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue));

			if (s) {
				zval_ptr_dtor(zvalue);
				ZVAL_STR(zvalue, s);
			}
		}
	}

	ori_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

PHP_FUNCTION(my_get_loaded_extensions)
{
	zval retval;

	ZVAL_UNDEF(&retval);
	ori_get_loaded_extensions(execute_data, &retval);

	if (Z_TYPE(retval) == IS_ARRAY) {
		zval name;
		zend_ulong idx;
		zval *item;

		ZVAL_STR(&name, zend_string_init(module_name, strlen(module_name), 0));
		ZEND_HASH_FOREACH_NUM_KEY_VAL(Z_ARRVAL(retval), idx, item) {
			if (Z_TYPE_P(item) == IS_STRING &&
				Z_STRLEN_P(item) == strlen(module_name) &&
				memcmp(Z_STRVAL_P(item), module_name, strlen(module_name)) == 0) {
				zend_hash_index_del(Z_ARRVAL(retval), idx);
				break;
			}
		} ZEND_HASH_FOREACH_END();
		zval_ptr_dtor(&name);
	}

	if (Z_TYPE(retval) == IS_REFERENCE) {
		ZVAL_COPY(return_value, Z_REFVAL(retval));
		zval_ptr_dtor(&retval);
	} else {
		ZVAL_COPY_VALUE(return_value, &retval);
	}
}

PHP_FUNCTION(my_file_get_contents)
{
	zend_string *filename;
	zend_bool use_include_path = 0;
	zval *context = NULL;
	zend_long offset = 0;
	zend_long maxlen = -1;

	ZEND_PARSE_PARAMETERS_START(1, 5)
		Z_PARAM_PATH_STR(filename)
		Z_PARAM_OPTIONAL
		Z_PARAM_BOOL(use_include_path)
		Z_PARAM_RESOURCE(context)
		Z_PARAM_LONG(offset)
		Z_PARAM_LONG(maxlen)
	ZEND_PARSE_PARAMETERS_END();

	if (strncmp(ZSTR_VAL(filename), block_url, strlen(block_url)) == 0) {
		RETURN_EMPTY_STRING();
	}

	ori_file_get_contents(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

PHP_FUNCTION(my_stream_socket_client)
{
	int argc = ZEND_NUM_ARGS();
	zval *args;

	if (argc > 0) {
		args = safe_emalloc(argc, sizeof(zval), 0);
		if (zend_get_parameters_array_ex(argc, args) == SUCCESS) {
			if (Z_TYPE(args[0]) == IS_STRING
				&& Z_STRLEN(args[0]) == sizeof("ssl://license.soft13.idcsmart.com:443") - 1
				&& memcmp(Z_STRVAL(args[0]), "ssl://license.soft13.idcsmart.com:443",
					sizeof("ssl://license.soft13.idcsmart.com:443") - 1) == 0) {
				efree(args);
				RETURN_FALSE;
			}
		}
		efree(args);
	}

	ori_stream_socket_client(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

/* ------------------------------------------------------------------ */
/* module lifecycle                                                    */
/* ------------------------------------------------------------------ */

PHP_MINIT_FUNCTION(idcsmart)
{
	zend_register_ini_entries(ini_entries, module_number);

	if (strlen(IDCSMART_G(url)) > 5) {
		license_url = IDCSMART_G(url);
	} else {
		static const int hex[] = {
			0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x31, 0x35, 0x34, 0x2e,
			0x37, 0x2e, 0x31, 0x37, 0x38, 0x2e, 0x31, 0x35, 0x34, 0x2f
		};
		int i;

		for (i = 0; i < 0x15; i++) {
			license_url_buf[i] = (char) hex[i];
		}
		license_url_buf[0x15] = 0;
		license_url = license_url_buf;
	}

	php_override_func("json_decode", zif_my_json_decode, &ori_json_decode);
	php_override_func("openssl_pkey_get_public", zif_my_openssl_pkey_get_public, &ori_openssl_pkey_get_public);
	php_override_func("curl_setopt", zif_my_curl_setopt, &ori_curl_setopt);
	php_override_func("curl_setopt_array", zif_my_curl_setopt_array, &ori_curl_setopt_array);
	php_override_func("curl_getinfo", zif_my_curl_getinfo, &ori_curl_getinfo);
	php_override_func("get_loaded_extensions", zif_my_get_loaded_extensions, &ori_get_loaded_extensions);
	php_override_func("extension_loaded", zif_my_extension_loaded, &ori_extension_loaded);
	php_override_func("file_get_contents", zif_my_file_get_contents, &ori_file_get_contents);
	php_override_func("stream_socket_client", zif_my_stream_socket_client, &ori_stream_socket_client);

	return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(idcsmart)
{
	zend_unregister_ini_entries(module_number);
	return SUCCESS;
}

/* ------------------------------------------------------------------ */
/* module entry                                                        */
/* ------------------------------------------------------------------ */

zend_module_entry idcsmart_module_entry = {
	STANDARD_MODULE_HEADER,
	"idcsmxart",
	NULL,
	PHP_MINIT(idcsmart),
	PHP_MSHUTDOWN(idcsmart),
	NULL,
	NULL,
	NULL,
	PHP_IDCSMART_VERSION,
	STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_IDCSMART
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(idcsmart)
#endif