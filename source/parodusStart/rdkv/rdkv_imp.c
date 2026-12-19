/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2019 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/
/**
 * @file rdkv_imp.c
 *
 * @description RDKV specific implementation of the parodusStart helpers.
 *
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include "cJSON.h"
#include "rfcapi.h"
#include "rdk_logger.h"
#include "rdkv_imp.h"
#include "secure_wrapper.h"

#define LOG_PARODUS_IF            "LOG.RDK.PARODUSIF"
#define WEBPA_CFG_FILE            "/etc/webpa_cfg.json"
#define WEBPA_CFG_OVERIDE_FILE    "/opt/webpa_cfg.json"
#define CRUD_CONFIG_FILE          "/opt/secure/parodus_cfg.json"
#define REBOOT_REASON_SECURE_FILE "/opt/secure/reboot/previousreboot.info"
#define HWMAC_FILE                "/tmp/.macAddress"
#define VERSION_FILE              "/version.txt"
#define PARTNERID_FILE            "/opt/www/authService/partnerId3.dat"

#define CONFIG_RES_FILE           "/tmp/adzvfchig-res.mch"

#define UNKNOWN_PARTNERID         "unknown"
#define PARTNERID_APPEND          "*,"
#define MAX_PARTNER_ID_SIZE       128

#define DNS_TEXT_URL              "Device.X_RDK_WebPA_DNSText.URL"
#define TOKEN_SERVER_URL          "Device.X_RDK_WebPA_TokenServer.URL"
#define SERVER_IP_URL             "Device.X_RDK_WebPA_Server.URL"
#define SERIAL_NUMBER             "Device.DeviceInfo.SerialNumber"
#define BOOT_TIME                 "Device.DeviceInfo.X_RDKCENTRAL-COM_BootTime"
#define PARTNERID                 "Device.DeviceInfo.X_RDKCENTRAL-COM_Syndication.PartnerId"

#define DEVICE_CONFIG_FILE_SCRIPT "backgroundrun sh /lib/rdk/getDeviceConfigFile.sh"
#define CERT_PREP_TIMEOUT_USECS   30000000
#define CERT_PREP_POLL_USECS      500000

#define VALUE_LEN                 1024

static char g_dnsTextUrl[VALUE_LEN] = {'\0'};
static char g_tokenServerUrl[VALUE_LEN] = {'\0'};
static char g_webpaInterface[BUFFER_LEN_64] = {'\0'};
static int g_acquireJwt = 0;
static int g_webpaPingTime = 0;
static int g_serverPort = 0;

static int g_rdkLoggerReady = 0;

void rdkv_log(int level, const char *msg, ...)
{
    va_list arg_ptr;
    char buf[BUFFER_LEN_256 * 4];

    va_start(arg_ptr, msg);
    if (g_rdkLoggerReady)
    {
        vsnprintf(buf, sizeof(buf), msg, arg_ptr);
        RDK_LOG(level == RDKV_LOG_ERROR ? RDK_LOG_ERROR : RDK_LOG_INFO,
                LOG_PARODUS_IF, "%s", buf);
    }
    else
    {
        vfprintf(level == RDKV_LOG_ERROR ? stderr : stdout, msg, arg_ptr);
    }
    va_end(arg_ptr);
}

FILE *log_init(void)
{
    /* RDK Logger Initialisation */
    rdk_LogOutput_File filelog;
    memset(&filelog, 0, sizeof(filelog));
    strncpy(filelog.fileName, "parodus.log", sizeof(filelog.fileName) - 1);
    filelog.fileName[sizeof(filelog.fileName) - 1] = '\0';
    strncpy(filelog.fileLocation, "/opt/logs/", sizeof(filelog.fileLocation) - 1);
    filelog.fileLocation[sizeof(filelog.fileLocation) - 1] = '\0';
    filelog.fileSizeMax = 0;
    filelog.fileCountMax = 0;

    rdk_logger_ext_config_t config = {
        .pModuleName = LOG_PARODUS_IF,            /* Module name */
        .loglevel = RDK_LOG_INFO,                 /* Default log level */
        .output = RDKLOG_OUTPUT_FILE,             /* Output to FILE*/
        .format = RDKLOG_FORMAT_WITH_TS,          /* Timestamped format */
        .pFilePolicy = &filelog                   /* using file output*/
    };

    if (rdk_logger_ext_init(&config) != RDK_SUCCESS)
    {
        printf("PARODUSIF : ERROR - Extended logger init failed\n");
    }

    if (0 == rdk_logger_init("/etc/debug.ini"))
    {
        g_rdkLoggerReady = 1;
        RDK_LOG(RDK_LOG_INFO, LOG_PARODUS_IF, "[%s:%d] RDK Logger initialized\n", __FUNCTION__, __LINE__);
    }
    return stdout;
}

void log_close(void)
{
    if (g_rdkLoggerReady)
    {
        g_rdkLoggerReady = 0;
        rdk_logger_deinit();
    }
}

/* RDKV does not publish the command; parodus is launched directly. */
int publishParodusCommand(const char *command)
{
    (void)command;
    return 0;
}

static void copyValue(char *dst, size_t dstLen, const char *src)
{
    if (dst == NULL || dstLen == 0)
    {
        return;
    }
    snprintf(dst, dstLen, "%s", src != NULL ? src : "");
}

static void removeNewlines(char *str)
{
    char *dst = str;
    for (; *str != '\0'; str++)
    {
        if (*str != '\n')
        {
            *dst++ = *str;
        }
    }
    *dst = '\0';
}

/* Strip characters which can break out of the quoted shell argument. */
static void sanitizeShellValue(char *str)
{
    char *dst = str;
    for (; *str != '\0'; str++)
    {
        if (*str != '"' && *str != '`' && *str != '$' && *str != '\\' && *str != '\n')
        {
            *dst++ = *str;
        }
    }
    *dst = '\0';
}

static const char *valueOrEmpty(const char *value)
{
    return value != NULL ? value : "";
}

static int appendParodusCommand(char *command, size_t commandLen, size_t *offset,
        const char *format, ...)
{
    va_list arguments;
    int written;

    if (*offset >= commandLen)
    {
        return -1;
    }

    va_start(arguments, format);
    written = vsnprintf(command + *offset, commandLen - *offset, format, arguments);
    va_end(arguments);
    if (written < 0 || (size_t)written >= commandLen - *offset)
    {
        return -1;
    }

    *offset += (size_t)written;
    return 0;
}


/* Reads the whole file into a NUL terminated buffer, returns length or -1. */
static long readFileAlloc(const char *path, char **out)
{
    FILE *fp = NULL;
    int fd;
    long size;
    size_t bytesRead;
    char *buf = NULL;

    *out = NULL;
    fd = open(path, O_RDONLY);
    if (fd == -1)
    {
        return -1;
    }
    fp = fdopen(fd, "r");
    if (fp == NULL)
    {
        close(fd);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET) != 0)
    {
        fclose(fp);
        return -1;
    }
    buf = (char *)malloc((size_t)size + 1);
    if (buf == NULL)
    {
        fclose(fp);
        return -1;
    }
    bytesRead = fread(buf, 1, (size_t)size, fp);
    fclose(fp);
    if (bytesRead != (size_t)size)
    {
        LogError("Error reading %s, bytes read: %zu of %ld\n", path, bytesRead, size);
        free(buf);
        return -1;
    }
    buf[bytesRead] = '\0';
    *out = buf;
    return (long)bytesRead;
}

static int getRfcValue(const char *paramName, const char *logName,
        char *value, size_t valueLen)
{
    RFC_ParamData_t param;

    memset(&param, 0, sizeof(param));
    getRFCParameter((char *)"webcfg", (char *)paramName, &param);
    if (strlen(param.value) == 0)
    {
        return -1;
    }
    LogInfo("[%s:%d] %s RFC PARAM VALUE = [ %s ]\n", __FUNCTION__, __LINE__, logName, param.value);
    copyValue(value, valueLen, param.value);
    return 0;
}

void get_url(char *parodusUrl, char *seshatUrl, char *buildType)
{
    /* Not used on RDKV; parodus defaults are applied. */
    (void)parodusUrl;
    (void)seshatUrl;
    (void)buildType;
}

int getDeviceMac(char *deviceMac, size_t macLen)
{
    char tempMAC[18] = {'\0'};
    size_t srcCount, dstCount = 0;
    FILE *fp = NULL;

    if (deviceMac == NULL || macLen == 0)
    {
        return -1;
    }
    deviceMac[0] = '\0';
    fp = fopen(HWMAC_FILE, "r");
    if (fp == NULL)
    {
        LogError("Unable to open %s\n", HWMAC_FILE);
        return 0;
    }
    size_t bytesRead = fread(tempMAC, 1, sizeof(tempMAC) - 1, fp);
    fclose(fp);
    LogInfo("The value of bytes read: %zu\n", bytesRead);
    for (srcCount = 0; srcCount < bytesRead && dstCount < 12 && dstCount + 1 < macLen; srcCount++)
    {
        if (tempMAC[srcCount] != ':')
        {
            deviceMac[dstCount++] = tempMAC[srcCount];
        }
    }
    deviceMac[dstCount] = '\0';
    return 0;
}

/* Reads the partner ID file into buf (size bufLen). Returns length, -1 on failure,
 * or -2 if the file is not smaller than bufLen. */
static long readPartnerIdFile(const char *path, char *buf, size_t bufLen)
{
    FILE *fp = NULL;
    long ch_count;
    size_t bytesRead;

    fp = fopen(path, "r");
    if (fp == NULL)
    {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (ch_count = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET) != 0)
    {
        fclose(fp);
        return -1;
    }
    if (ch_count >= (long)bufLen)
    {
        fclose(fp);
        return -2;
    }
    bytesRead = fread(buf, 1, (size_t)ch_count, fp);
    fclose(fp);
    if (bytesRead != (size_t)ch_count)
    {
        return -1;
    }
    buf[bytesRead] = '\0';
    return (long)bytesRead;
}

int getPartnerId(char *partnerId, size_t partnerIdLen)
{
    char rawPartnerId[MAX_PARTNER_ID_SIZE] = {'\0'};
    long len;

    if (partnerId == NULL || partnerIdLen == 0)
    {
        return -1;
    }
    partnerId[0] = '\0';

    len = readPartnerIdFile(PARTNERID_FILE, rawPartnerId, sizeof(rawPartnerId));
    if (len == -2)
    {
        LogError("[%s:%d] Partner ID file %s exceeds max size %d, ignoring\n",
                 __FUNCTION__, __LINE__, PARTNERID_FILE, MAX_PARTNER_ID_SIZE - 1);
        return 0;
    }
    if (len < 0)
    {
        getRfcValue(PARTNERID, "PARTNERID", rawPartnerId, sizeof(rawPartnerId));
    }
    else if (len == 0)
    {
        LogInfo("Partner ID file is Empty %s\n", PARTNERID_FILE);
    }

    removeNewlines(rawPartnerId);
    if (rawPartnerId[0] == '\0' || strcmp(rawPartnerId, UNKNOWN_PARTNERID) == 0)
    {
        return 0;
    }
    LogInfo("[%s:%d]PARTNERID = [ %s ]\n", __FUNCTION__, __LINE__, rawPartnerId);
    snprintf(partnerId, partnerIdLen, "%s%s", PARTNERID_APPEND, rawPartnerId);
    LogInfo("[%s:%d]Formatted partner ID for Parodus = [ %s ]\n", __FUNCTION__, __LINE__, partnerId);
    return 0;
}

static void loadWebpaCfgFile(char **webpaUrl)
{
    char *webpaCfgFile = NULL;
    cJSON *webpa_cfg = NULL;
    cJSON *serverIp = NULL;
    cJSON *aJwt = NULL;
    cJSON *DeviceNwkIf = NULL;
    cJSON *srvrPort = NULL;
    cJSON *MaxPingWaitTimeInSec = NULL;
    long len = readFileAlloc(WEBPA_CFG_OVERIDE_FILE, &webpaCfgFile);

    if (len < 0)
    {
        len = readFileAlloc(WEBPA_CFG_FILE, &webpaCfgFile);
    }
    if (len < 0)
    {
        LogError("Failed to open Webpa cfg file %s\n", WEBPA_CFG_FILE);
        return;
    }
    if (len == 0)
    {
        LogInfo("WebPA config file is Empty %s\n", WEBPA_CFG_FILE);
        free(webpaCfgFile);
        return;
    }

    webpa_cfg = cJSON_Parse(webpaCfgFile);
    free(webpaCfgFile);
    if (webpa_cfg == NULL)
    {
        return;
    }

    serverIp = cJSON_GetObjectItem(webpa_cfg, "ServerIP");
    if (serverIp != NULL && serverIp->valuestring != NULL && (*webpaUrl)[0] == '\0')
    {
        char *url = strdup(serverIp->valuestring);
        if (url != NULL)
        {
            free(*webpaUrl);
            *webpaUrl = url;
        }
    }
    aJwt = cJSON_GetObjectItem(webpa_cfg, "acquire-jwt");
    if (aJwt != NULL)
    {
        g_acquireJwt = aJwt->valueint;
        LogInfo("acquireJWT = [ %d ]\n", g_acquireJwt);
    }
    DeviceNwkIf = cJSON_GetObjectItem(webpa_cfg, "DeviceNetworkInterface");
    if (DeviceNwkIf != NULL && DeviceNwkIf->valuestring != NULL)
    {
        copyValue(g_webpaInterface, sizeof(g_webpaInterface), DeviceNwkIf->valuestring);
        LogInfo("NetworkIF = [ %s ]\n", g_webpaInterface);
    }
    srvrPort = cJSON_GetObjectItem(webpa_cfg, "ServerPort");
    if (srvrPort != NULL)
    {
        g_serverPort = srvrPort->valueint;
        LogInfo("serverPort = [ %d ]\n", g_serverPort);
    }
    MaxPingWaitTimeInSec = cJSON_GetObjectItem(webpa_cfg, "MaxPingWaitTimeInSec");
    if (MaxPingWaitTimeInSec != NULL)
    {
        g_webpaPingTime = MaxPingWaitTimeInSec->valueint;
        LogInfo("pingWaitTime = [ %d ]\n", g_webpaPingTime);
    }
    cJSON_Delete(webpa_cfg);
}

int getWebpaConfig(const char *buildType, const char *partnerId, char **webpaUrl,
        char **tokenServerUrl, char **dnsTextUrl)
{
    char rfcUrl[VALUE_LEN] = {'\0'};

    (void)buildType;
    (void)partnerId;

    if (webpaUrl == NULL || tokenServerUrl == NULL || dnsTextUrl == NULL)
    {
        return -1;
    }

    getRfcValue(SERVER_IP_URL, "SERVER_IP_URL", rfcUrl, sizeof(rfcUrl));
    *webpaUrl = strdup(rfcUrl);
    if (*webpaUrl == NULL)
    {
        return -1;
    }
    /* RFC value takes precedence; cfg file ServerIP is used only when it is empty */
    g_acquireJwt = 0;
    g_webpaPingTime = 0;
    g_serverPort = 0;
    g_webpaInterface[0] = '\0';
    loadWebpaCfgFile(webpaUrl);

    g_dnsTextUrl[0] = '\0';
    g_tokenServerUrl[0] = '\0';
    getRfcValue(DNS_TEXT_URL, "DNS_TEXT_URL", g_dnsTextUrl, sizeof(g_dnsTextUrl));
    getRfcValue(TOKEN_SERVER_URL, "TOKEN_SERVER_URL", g_tokenServerUrl, sizeof(g_tokenServerUrl));
    *dnsTextUrl = g_dnsTextUrl;
    *tokenServerUrl = g_tokenServerUrl;
    return 0;
}

int getAcquireJwt(void)
{
    return g_acquireJwt;
}

int getServerPort(void)
{
    return g_serverPort;
}

int getWebpaPingTime(void)
{
    return g_webpaPingTime;
}

/* The preparation script runs under backgroundrun, so the certificate file may appear after launch returns. */
int getDeviceConfigFile(void)
{
    struct stat status;
    useconds_t waited = 0;

    if (v_secure_system(DEVICE_CONFIG_FILE_SCRIPT) != 0)
    {
        LogError("[%s][%d] Failed to launch certificate preparation\n", __FUNCTION__, __LINE__);
        return -1;
    }
    while (stat(CONFIG_RES_FILE, &status) != 0)
    {
        if (waited >= CERT_PREP_TIMEOUT_USECS)
        {
            LogError("[%s][%d] Client cert file %s not created within timeout\n",
                    __FUNCTION__, __LINE__, CONFIG_RES_FILE);
            return -1;
        }
        usleep(CERT_PREP_POLL_USECS);
        waited += CERT_PREP_POLL_USECS;
    }
    return 0;
}

int getClientCertPath(int decodeStatus, char *clientCertPath, size_t pathLen)
{
    int ret = 0;
    struct stat status;

    if (clientCertPath == NULL || pathLen == 0)
    {
        return -1;
    }
    clientCertPath[0] = '\0';
    if (decodeStatus < 0)
    {
        LogError("[%s][%d] Certificate preparation failed, no client cert selected\n",
                __FUNCTION__, __LINE__);
        return -1;
    }
    if (stat(CONFIG_RES_FILE, &status) == 0)
    {
        copyValue(clientCertPath, pathLen, CONFIG_RES_FILE);
    }
    else
    {
        LogInfo("[%s][%d] Client cert file %s not found\n", __FUNCTION__, __LINE__, CONFIG_RES_FILE);
    }
    return ret;
}

int getSslReferenceName(int decodeStatus, char *referenceName, size_t referenceLen)
{
    (void)decodeStatus;
    (void)referenceName;
    (void)referenceLen;
    return 0;
}

int getSslEngine(const char *clientCertPath, char *sslEngine, size_t engineLen)
{
    (void)clientCertPath;
    if (sslEngine == NULL || engineLen == 0)
    {
        return -1;
    }
    sslEngine[0] = '\0';
    return 0;
}

int getSslCertType(char *certType, size_t certTypeLen)
{
    if (certType == NULL || certTypeLen == 0)
    {
        return -1;
    }
    certType[0] = '\0';
    return 0;
}

int getWebpaInterface(char *interfaceName, size_t interfaceLen)
{
    if (interfaceName == NULL || interfaceLen == 0)
    {
        return -1;
    }
    /* Interface comes from the webpa cfg file; empty when not configured */
    copyValue(interfaceName, interfaceLen, g_webpaInterface);
    return 0;
}

void getBootTime(unsigned int *bootTime, int *waitTime)
{
    char value[BUFFER_LEN_64] = {'\0'};

    if (bootTime != NULL)
    {
        *bootTime = 0;
        if (getRfcValue(BOOT_TIME, "BOOT_TIME", value, sizeof(value)) == 0)
        {
            *bootTime = (unsigned int)strtoul(value, NULL, 10);
        }
    }
    if (waitTime != NULL)
    {
        *waitTime = 0;
    }
}

void getModelName(char *modelName, size_t len)
{
    copyValue(modelName, len, getenv("MODEL_NUM"));
}

void getSerialNumber(char *serialNumber, size_t len)
{
    char value[BUFFER_LEN_256] = {'\0'};

    getRfcValue(SERIAL_NUMBER, "SERIAL_NUMBER", value, sizeof(value));
    copyValue(serialNumber, len, value);
}

void getFirmwareName(char *fwName, size_t fwNameLen)
{
    char line[BUFFER_LEN_128] = {'\0'};
    char *token = NULL;
    FILE *fp = NULL;

    if (fwName == NULL || fwNameLen == 0)
    {
        return;
    }
    fwName[0] = '\0';
    fp = fopen(VERSION_FILE, "r");
    if (fp == NULL)
    {
        return;
    }
    if (fgets(line, sizeof(line), fp) != NULL)
    {
        strtok(line, ":");
        token = strtok(NULL, ":");
        if (token != NULL)
        {
            copyValue(fwName, fwNameLen, token);
            removeNewlines(fwName);
        }
        else
        {
            LogError("Error: Token is null\n");
        }
    }
    fclose(fp);
}

void getManufacturer(char *manufacturer, size_t len)
{
    copyValue(manufacturer, len, getenv("MANUFACTURE"));
}

void getRebootReason(char *rebootReason, size_t reasonLen)
{
    char *rebootReasonFile = NULL;
    cJSON *rebootFile = NULL;
    cJSON *reason = NULL;
    long len;

    if (rebootReason == NULL || reasonLen == 0)
    {
        return;
    }
    rebootReason[0] = '\0';

    len = readFileAlloc(REBOOT_REASON_SECURE_FILE, &rebootReasonFile);
    if (len < 0)
    {
        LogError("Failed to open reboot reason file %s\n", REBOOT_REASON_SECURE_FILE);
        return;
    }
    if (len == 0)
    {
        LogInfo("Reboot reason file is Empty %s\n", REBOOT_REASON_SECURE_FILE);
        free(rebootReasonFile);
        return;
    }
    rebootFile = cJSON_Parse(rebootReasonFile);
    free(rebootReasonFile);
    if (rebootFile == NULL)
    {
        return;
    }
    reason = cJSON_GetObjectItem(rebootFile, "reason");
    if (reason != NULL && reason->valuestring != NULL)
    {
        copyValue(rebootReason, reasonLen, reason->valuestring);
        sanitizeShellValue(rebootReason);
    }
    cJSON_Delete(rebootFile);
}

int buildParodusCommand(char *command, size_t commandLen,
        const ParodusCommandConfig *config)
{
    size_t offset = 0;

    if (command == NULL || commandLen == 0 || config == NULL)
    {
        LogError("buildParodusCommand: invalid input\n");
        return -1;
    }
    command[0] = '\0';

    if (appendParodusCommand(command, commandLen, &offset,
            "backgroundrun /usr/bin/parodus "
            "--hw-mac=%s --webpa-ping-time=%d --webpa-interface-used=%s --webpa-url=%s "
            "--partner-id=%s --webpa-backoff-max=9 --ssl-cert-path=%s --acquire-jwt=%d "
            "--dns-txt-url=%s --jwt-public-key-file=%s --jwt-algo=RS256 --record-jwt-payload=%s "
            "--crud-config-file=%s --hw-manufacturer=%s --fw-name=%s --hw-model=%s "
            "--hw-serial-number=%s --boot-time=%u --hw-last-reboot-reason=\"%s\" "
            "--client-cert-path=%s --token-server-url=%s",
            valueOrEmpty(config->deviceMac), config->webpaPingTime,
            valueOrEmpty(config->webpaInterface), valueOrEmpty(config->webpaUrl),
            valueOrEmpty(config->partnerId), SSL_CERT_BUNDLE, config->acquireJwt,
            valueOrEmpty(config->dnsTextUrl), JWT_KEY, RECORD_JWT_PAYLOAD_FILE,
            CRUD_CONFIG_FILE, valueOrEmpty(config->manufacturer),
            valueOrEmpty(config->firmwareVersion), valueOrEmpty(config->modelName),
            valueOrEmpty(config->serialNumber), config->bootTime,
            valueOrEmpty(config->lastRebootReason),
            valueOrEmpty(config->clientCertPath), valueOrEmpty(config->tokenServerUrl)) != 0)
    {
        LogError("buildParodusCommand: failed to append parodus args (offset=%zu, commandLen=%zu)\n",
                offset, commandLen);
        return -1;
    }
    return 0;
}

int startParodusProcess(const char *command)
{
    if (command == NULL)
    {
        LogError("Invalid parodus command\n");
        return -1;
    }
    LogInfo("Starting parodus process ..\n");
    return system(command);
}
