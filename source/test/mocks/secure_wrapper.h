#ifndef SECURE_WRAPPER_MOCK_H_
#define SECURE_WRAPPER_MOCK_H_

#ifdef __cplusplus
extern "C"
{
#endif

/* Defined by the test double in rdkvImpTest.cpp. */
int v_secure_system(const char *format, ...);

#ifdef __cplusplus
}
#endif

#endif
