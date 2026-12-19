#ifndef RDK_LOGGER_MOCK_H_
#define RDK_LOGGER_MOCK_H_

#include <stdio.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define RDK_SUCCESS 0

typedef enum
{
    RDK_LOG_FATAL = 0,
    RDK_LOG_ERROR,
    RDK_LOG_WARN,
    RDK_LOG_NOTICE,
    RDK_LOG_INFO,
    RDK_LOG_DEBUG,
    RDK_LOG_TRACE
} rdk_LogLevel;

typedef enum
{
    RDKLOG_OUTPUT_CONSOLE = 0,
    RDKLOG_OUTPUT_FILE
} rdk_LogOutput;

typedef enum
{
    RDKLOG_FORMAT_WITH_TS = 0,
    RDKLOG_FORMAT_WITHOUT_TS
} rdk_LogFormat;

typedef struct
{
    char fileName[256];
    char fileLocation[256];
    unsigned int fileSizeMax;
    unsigned int fileCountMax;
} rdk_LogOutput_File;

typedef struct
{
    const char *pModuleName;
    int loglevel;
    int output;
    int format;
    void *pFilePolicy;
} rdk_logger_ext_config_t;

int rdk_logger_ext_init(rdk_logger_ext_config_t *config);
int rdk_logger_init(const char *cfgFile);
void rdk_logger_deinit(void);

#define RDK_LOG(level, module, ...) \
    do                              \
    {                               \
        (void)(level);              \
        (void)(module);             \
        printf(__VA_ARGS__);        \
    } while (0)

#ifdef __cplusplus
}
#endif

#endif
