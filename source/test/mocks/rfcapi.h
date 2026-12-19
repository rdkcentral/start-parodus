#ifndef RFCAPI_MOCK_H_
#define RFCAPI_MOCK_H_

#ifdef __cplusplus
extern "C"
{
#endif

#define MAX_PARAM_LEN (2 * 1024)

typedef enum
{
    WDMP_SUCCESS = 0,
    WDMP_FAILURE
} WDMP_STATUS;

typedef struct _RFC_Param_t
{
    char name[MAX_PARAM_LEN];
    char value[MAX_PARAM_LEN];
    int type;
} RFC_ParamData_t;

/* Signature matches the test double defined in start_parodus_test_rdkv.cpp. */
int getRFCParameter(char *pRequestorName, char *pRFCParamName, RFC_ParamData_t *paramData);

#ifdef __cplusplus
}
#endif

#endif
