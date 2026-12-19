#ifndef SECURE_WRAPPER_MOCK_H_
#define SECURE_WRAPPER_MOCK_H_

#ifdef __cplusplus
extern "C"
{
#endif

/* Defined by the test double in start_parodus_test_rdkv.cpp. */
int v_secure_system(const char *format, ...);

#ifdef __cplusplus
}
#endif

#endif
