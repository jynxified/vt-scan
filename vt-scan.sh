#!/bin/bash
####################################################################################################
# Scan files for malware using the VirusTotal web API
# Written by @Jynx
# https://github.com/jynxified
# jynxified@proton.me
# 
# History:
# 1.2.0 (2026-12-07) - Various bug fixes and improvements.
# 1.1.0 (2026-10-04) - Option "-s|--stop-on-match" added.
# 1.0.0 (2026-07-26) - Initial version
#
# Disclaimer:
# This script is provided "as is" without any warranty of any kind, either expressed or implied.
# Use it entirely at your own risk. The author (that's me) shall not be liable for any damages,
# data loss, system failures, or serious trouble you, your relatives, their neighbors or beloved
# pets might get into caused by the use or misuse of this script.
#
# Licensed under "CC BY-NC-ND 4.0" (https://creativecommons.org/licenses/by-nc-nd/4.0/).
####################################################################################################

# Text colors
BOLD="\e[1m"
BLUE="\e[34m"
RED="\e[31m"
GREEN="\e[32m"
MAGENTA="\e[35m"
YELLOW="\e[33m"
GREY="\e[90m"
NC="\e[0m"

# Icons
ICON_MAIL="\U0001F4E7"
ICON_GITHUB="\u2699\uFE0F"
ICON_BLOG="\U0001F310"
ICON_SKULL="\U0001F480"
ICON_WARNING="\U0001F50D"
ICON_OKAY="\u2705"

# Upper limits of the numeric options
readonly MAX_SCAN_THROTTLE_DELAY=3600
readonly MAX_GRACE_ATTEMPTS=60
readonly MAX_MAXDEPTH=100

# Variables
P_API_KEY_FILE=""
P_SCAN_THROTTLE_DELAY=0
P_STOP_ON_MATCH="N"
P_VERBOSE_MODE="N"
P_ULTRA_VERBOSE_MODE="N"
P_GRACE_ATTEMPTS=5
P_GRACE_DELAY=10
P_MAXDEPTH=10
P_LOGFILE=""
P_PATHS=()
P_FILES=()

VT_URL="https://www.virustotal.com/api/v3/files"
VT_ANALYSES_URL="https://www.virustotal.com/api/v3/analyses"

UPLOADED_ANALYSIS_ID=""
ANALYSIS_COMPLETED="N"

PROCESSED_PATHS_CNTR=0
SCANNED_FILES_CNTR=0
MALICIOUS_FILES_CNTR=0
SUSPICIOUS_FILES_CNTR=0
UNDETECTED_FILES_CNTR=0
HARMLESS_FILES_CNTR=0
SKIPPED_CNTR=0
FAILED_CNTR=0

MALICIOUS_FILES=()
SUSPICIOUS_FILES=()

####################################################################################################
# Validate and extract input parameters
####################################################################################################

#
# Displays usage information for the script with all parameters and options.
#
function showHelp {

    echo
    
    echo -e "----------------------------------------------------------------------------------"
    echo -e "                        ${BOLD}Malware Scan Using VirusTotal™ API${NC}"
    echo -e "----------------------------------------------------------------------------------"
    echo -e "                                  ${BOLD}Version 1.2.0${NC}"
    echo -e "----------------------------------------------------------------------------------"
    echo -e "    ${ICON_MAIL}jynxified@proton.me | ${ICON_GITHUB} ${BLUE}github.com/jynxified${NC} | ${ICON_BLOG}${BLUE}jynxified.wordpress.com${NC}"
    echo -e "----------------------------------------------------------------------------------"
    echo
    echo -e "Usage: vt-scan ${MAGENTA}OPTIONS${NC} ${YELLOW}PATH|PATTERN${NC} [${YELLOW}PATH|PATTERN${NC} ...]"
    echo
    echo -e "  ${MAGENTA}-a, --apikey FILE${NC}\t\t${BOLD}MANDATORY${NC}. File containing a VirusTotal API access key. If you do"
    echo -e "\t\t\t\tnot have one yet, you need to sign up at VirusTotal first. You"
    echo -e "\t\t\t\tcan find more information on this issue here:"
    echo -e "\t\t\t\t${BLUE}https://docs.virustotal.com/docs/please-give-me-an-api-key${NC}"
    echo    
    echo -e "  ${MAGENTA}-t, --throttle SECONDS${NC}\t${BOLD}OPTIONAL${NC}. Delay in seconds between two consecutive file scans."
    echo -e "\t\t\t\tDepending on your account type, VirusTotal only allows a certain"
    echo -e "\t\t\t\tnumber of requests (4 per minute and 500 per day for free accounts)."
    echo -e "\t\t\t\tThis option can be used to throttle scan requests accordingly. The"
    echo -e "\t\t\t\tdefault value is $P_SCAN_THROTTLE_DELAY, the maximum is $MAX_SCAN_THROTTLE_DELAY."
    echo    
    echo -e "  ${MAGENTA}-g, --grace ATTEMPTS${NC}\t\t${BOLD}OPTIONAL${NC}. The number of attempts to retrieve a file's VirusTotal"
    echo -e "\t\t\t\tscan report while it is still in progress. Scanning new files (i.e.,"
    echo -e "\t\t\t\tfiles that VirusTotal has not seen before) takes some time to complete."
    echo -e "\t\t\t\tIn this case, the program will pause and repeatedly try to retrieve"
    echo -e "\t\t\t\tthe report. The default value is $P_GRACE_ATTEMPTS, with a $P_GRACE_DELAY-second delay between"
    echo -e "\t\t\t\tconsecutive attempts. If the report still cannot be retrieved after"
    echo -e "\t\t\t\tthis \"grace period,\" the file will be skipped. The maximum is $MAX_GRACE_ATTEMPTS."
    echo    
    echo -e "  ${MAGENTA}-m, --maxdepth DEPTH${NC}\t\t${BOLD}OPTIONAL${NC}. Maximum recursion depth for subdirectory file searches."
    echo -e "\t\t\t\tThe default value is $P_MAXDEPTH, the maximum is $MAX_MAXDEPTH. The value 0 means"
    echo -e "\t\t\t\tno recursion."
    echo    
    echo -e "  ${MAGENTA}-s, --stop-on-match${NC}\t\t${BOLD}OPTIONAL${NC}. This option tells the scan to stop immediately on the"
    echo -e "\t\t\t\tfirst match (suspicious or malicious). If you omit it, vt-scan"
    echo -e "\t\t\t\twill still report any matches, but it won't stop until it has"
    echo -e "\t\t\t\tscanned every single file you passed to it."
    echo    
    echo -e "  ${MAGENTA}-v, --verbose${NC}\t\t\t${BOLD}OPTIONAL${NC}. Debug mode. Display detailed status information for each"
    echo -e "\t\t\t\texecuted processing step. Without this option, only the result of"
    echo -e "\t\t\t\ta file scan is printed as a CSV-formatted line."
    echo    
    echo -e "  ${MAGENTA}-vv, --ultraverbose${NC}\t\t${BOLD}OPTIONAL${NC}. Trace mode. Display extremely detailed status information"
    echo -e "\t\t\t\tfor each executed processing step. Displays even more information"
    echo -e "\t\t\t\tthan -v | --verbose."
    echo    
    echo -e "  ${MAGENTA}-l, --logfile FILE${NC}\t\t${BOLD}OPTIONAL${NC}. Writes all debug and trace messages to the specified log"
    echo -e "\t\t\t\tfile instead of printing them to the console. This option only takes"
    echo -e "\t\t\t\teffect if the -v or -vv option is also used."
    echo
    echo -e "Licensed under ${BOLD}CC BY-NC-ND 4.0${NC} (https://creativecommons.org/licenses/by-nc-nd/4.0/)"
    echo
    echo -e "${BOLD}Please note:${NC} This program is independent software and is not affiliated with, endorsed by, or sponsored"
    echo -e "by VirusTotal or its parent company, Chronicle Security Ireland Limited (a subsidiary of Alphabet Inc.)."
    echo -e "VirusTotal is a registered trademark of Chronicle Security Ireland Limited. This program merely utilizes"
    echo -e "the official VirusTotal API to provide its functionality."
}

#
# Validates an input parameter.
# 
# Input parameters:
#  - [1] : The name of the input parameter.
#  - [2] : The value of the input parameter.
#
function validateParam {

    PARAM_NAME=$1
    PARAM_VALUE=$2
    if [[ -z "$PARAM_VALUE" || "$PARAM_VALUE" == -* ]]
    then
        echo -e "${RED}Option \"$PARAM_NAME\" requires an argument.${NC}"
        exit 1
    fi
}

#
# Validates that the value of a numeric input parameter is an integer between 0 and the given maximum.
# Leading zeros are allowed. The number of significant digits is checked before any arithmetic is done, so
# overlong values cannot overflow.
#
# Input parameters:
#  - [1] : The name of the input parameter.
#  - [2] : The value of the input parameter.
#  - [3] : The maximum allowed value.
#
function validateIntegerRange {

    local paramName=$1
    local paramValue=$2
    local maxValue=$3
    if [[ ! "$paramValue" =~ ^0*([0-9]{1,9})$ ]] || (( 10#${BASH_REMATCH[1]} > maxValue ))
    then
        echo -e "${RED}Option \"$paramName\" requires an integer between 0 and $maxValue, but got \"$paramValue\".${NC}"
        exit 1
    fi
}


# Parse input parameters.
while [[ $# -gt 0 ]]
do
    case $1 in
        -a|--apikey)
            validateParam "$1" "$2"
            P_API_KEY_FILE="$2"
            shift 2
            ;;
        -t|--throttle)
            validateParam "$1" "$2"
            validateIntegerRange "$1" "$2" "$MAX_SCAN_THROTTLE_DELAY"
            P_SCAN_THROTTLE_DELAY=$((10#$2))
            shift 2
            ;;
        -g|--grace)
            validateParam "$1" "$2"
            validateIntegerRange "$1" "$2" "$MAX_GRACE_ATTEMPTS"
            P_GRACE_ATTEMPTS=$((10#$2))
            shift 2
            ;;
        -m|--maxdepth)
            validateParam "$1" "$2"
            validateIntegerRange "$1" "$2" "$MAX_MAXDEPTH"
            P_MAXDEPTH=$((10#$2))
            shift 2
            ;;
        -s|--stop-on-match)
            P_STOP_ON_MATCH="Y"
            shift
            ;;
        -v|--verbose)
            P_VERBOSE_MODE="Y"
            shift
            ;;
        -vv|--ultraverbose)
            P_VERBOSE_MODE="Y"
            P_ULTRA_VERBOSE_MODE="Y"
            shift
            ;;
        -l|--logfile)
            validateParam "$1" "$2"
            P_LOGFILE=$2
            shift 2
            ;;
        -h|--help)
            showHelp
            exit 0
            ;;
        -*)
            echo -e "${RED}Unknown option '$1'. Use -h|--help for a list of all supported options.${NC}"
            exit 1
            ;;
        *)
            P_PATHS+=("$1")
            shift
            ;;
    esac
done

####################################################################################################
# Functions
####################################################################################################

#
# Writes a log message.
# 
# Input parameters:
#  - [1] : Verbose level (0=info, 1=debug, 2=trace)
#  - [2] : The log message
#
function logMessage {

    local verboseLevel=$1
    local logLine=$2
    if [[ ("$verboseLevel" == "0") || ("$verboseLevel" == "1" && "$P_VERBOSE_MODE" == "Y") || ("$verboseLevel" == "2" && "$P_ULTRA_VERBOSE_MODE" == "Y") ]]
    then
        if [[ ("$verboseLevel" == "0") || ("$P_LOGFILE" == "") ]]
        then
            echo -e "$logLine"
        else
            echo -e "$logLine" >>"$P_LOGFILE"
        fi
    fi
}

#
# Prints a message on the exceeded VirusTotal request quota and terminates the script.
#
function exitOnQuotaExceeded {

    echo -e "${RED}You exceeded the maximum number of allowed requests for your VirusTotal account. Use -t|--throttle or wait for the rate limit to reset.${NC}"
    exit 1
}

#
# Upload file to VirusTotal for malware analysis.
#
# Globals (set):
#  - UPLOADED_ANALYSIS_ID : The id of the analysis started by a successful upload.
#
# Input parameters:
#  - [1] : The VirusTotal API key to use.
#  - [2] : The path and name of the file to be uploaded.
#
# Return values:
#  - 0 : Upload was successful.
#  - 1 : Upload failed.
#  - 2 : Upload was rejected by VirusTotal.
#
function uploadFile {

    API_KEY=$1
    FILE=$2

    # Quote the path for curl's form syntax, so that characters such as ";" or "," in file names are not
    # interpreted as form-part parameters. Backslashes and double quotes have to be escaped inside the quotes.
    local quotedFile=${FILE//\\/\\\\}
    quotedFile=${quotedFile//\"/\\\"}

    logMessage 1 "${BLUE}[ SCAN ]${NC} Uploading file: ${BLUE}$VT_URL${NC}"

    VT_UPLOAD_RESPONSE=$(curl -s --request POST \
        --url $VT_URL \
        --header "accept: application/json" \
        --header "content-type: multipart/form-data" \
        --form "file=@\"$quotedFile\"" \
        --header @- <<<"x-apikey: $API_KEY")
    RC_CODE=$?

    if [ $RC_CODE != 0 ]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Upload failed, error code: $RC_CODE.${NC}"
        logMessage 1 "${BLUE}[ SCAN ]${NC} Response: ${MAGENTA}$VT_UPLOAD_RESPONSE${NC}"
        ((FAILED_CNTR++))
        return 1 # Upload failed
    fi
        
    logMessage 2 "${BLUE}[ SCAN ]${NC} Response: ${MAGENTA}$VT_UPLOAD_RESPONSE${NC}"

    if [[ $(echo "$VT_UPLOAD_RESPONSE" | grep -F -c "\"error\"") != 0 ]]
    then
        UPLOAD_ERROR=$(echo "$VT_UPLOAD_RESPONSE" | sed -e 's/^.*code\": \"//g' -e 's/\".*$//g')
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Upload was rejected by VirusTotal, error code: \"$UPLOAD_ERROR\".${NC}"
        ((FAILED_CNTR++))
        return 2 # Upload rejected
    fi

    UPLOADED_ANALYSIS_ID=$(jq -r '.data.id // empty' <<<"$VT_UPLOAD_RESPONSE" 2>/dev/null)
    if [[ ! "$UPLOADED_ANALYSIS_ID" =~ ^[A-Za-z0-9+/=_-]+$ ]]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Upload response contains no valid analysis id.${NC}"
        UPLOADED_ANALYSIS_ID=""
        ((FAILED_CNTR++))
        return 2 # Upload rejected
    fi

    logMessage 2 "${BLUE}[ SCAN ]${NC} Upload accepted, analysis ID: ${MAGENTA}$UPLOADED_ANALYSIS_ID${NC}"

    return 0 # Upload successful
}

#
# Checks whether the analysis started by the upload of the current file has been completed. Does nothing
# if the current file was not uploaded or its analysis has already been completed.
#
# Globals (read):
#  - UPLOADED_ANALYSIS_ID : The id of the analysis started by the upload of the current file.
#
# Globals (set):
#  - ANALYSIS_COMPLETED : "Y" as soon as VirusTotal reports the analysis as completed.
#
# Input parameters:
#  - [1] : The VirusTotal API key to use.
#
# Return values:
#  - 0 : No analysis is pending, the file report can be retrieved.
#  - 1 : The analysis is still queued or in progress.
#  - 2 : The analysis status could not be retrieved or the analysis failed.
#
function checkUploadedAnalysis {

    local apiKey=$1
    local response
    local rcCode
    local status

    if [[ -z "$UPLOADED_ANALYSIS_ID" || "$ANALYSIS_COMPLETED" == "Y" ]]
    then
        return 0 # No analysis pending
    fi

    logMessage 2 "${BLUE}[ SCAN ]${NC} Checking analysis status: ${BLUE}$VT_ANALYSES_URL/$UPLOADED_ANALYSIS_ID${NC}"

    response=$(curl -s --request GET \
        --url "$VT_ANALYSES_URL/$UPLOADED_ANALYSIS_ID" \
        --header "accept: application/json" \
        --header @- <<<"x-apikey: $apiKey")
    rcCode=$?

    if [[ $rcCode -ne 0 ]]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Analysis status request failed, error code $rcCode.${NC}"
        ((FAILED_CNTR++))
        return 2 # Analysis status unavailable
    fi

    logMessage 2 "${BLUE}[ SCAN ]${NC} Response: ${MAGENTA}$response${NC}"

    if grep -q -E "(QuotaExceededError|429 Too Many Requests)" <<<"$response"
    then
        exitOnQuotaExceeded
    fi

    status=$(jq -r '.data.attributes.status // empty' <<<"$response" 2>/dev/null)
    case "$status" in
        completed)
            logMessage 2 "${BLUE}[ SCAN ]${NC} Analysis is completed."
            ANALYSIS_COMPLETED="Y"
            return 0 # Analysis completed
            ;;
        queued|in-progress)
            logMessage 2 "${BLUE}[ SCAN ]${NC} Analysis is currently $status."
            return 1 # Analysis in progress
            ;;
        *)
            logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Unexpected analysis status \"$status\", skipping file.${NC}"
            ((FAILED_CNTR++))
            return 2 # Analysis failed
            ;;
    esac
}

#
# Calculates the percentage of two numbers.
# 
# Input parameters:
#  - [1] : The part number.
#  - [2] : The total number.
#
function calcPercentage {
    PART=$1
    TOTAL=$2
    echo $(( PART * 100 / TOTAL ))
}

#
# Map a percentage value to a textual malware infection probability (LOW, MEDIUM, HIGH).
#
# Input parameters:
#  - [1] : Percentage value.
#
function getMalwareCertaintyLevel {
    PERCENTAGE=$1
    if [[ "$PERCENTAGE" -le 20 ]]
    then
        echo "LOW"
    elif [[ "$PERCENTAGE" -le 50 ]]
    then
        echo "MEDIUM"
    else
        echo "HIGH"
    fi
}

#
# Reads the engine statistics ("last_analysis_stats") from a VirusTotal file report.
#
# Globals (set):
#  - MALICIOUS_HITS, SUSPICIOUS_HITS, UNDETECTED_HITS, HARMLESS_HITS
#
# Input parameters:
#  - [1] : The JSON response of the VirusTotal file report request.
#
# Return values:
#  - 0 : All four statistics were read and are non-negative integers.
#  - 1 : The response is not valid JSON or lacks valid engine statistics.
#
function readAnalysisStats {

    local response=$1
    local stats
    local value

    stats=$(jq -r '.data.attributes.last_analysis_stats
        | [.malicious, .suspicious, .undetected, .harmless]
        | map(tostring)
        | join(" ")' <<<"$response") || return 1

    read -r MALICIOUS_HITS SUSPICIOUS_HITS UNDETECTED_HITS HARMLESS_HITS <<<"$stats"

    for value in "$MALICIOUS_HITS" "$SUSPICIOUS_HITS" "$UNDETECTED_HITS" "$HARMLESS_HITS"
    do
        if [[ ! "$value" =~ ^[0-9]+$ ]]
        then
            return 1
        fi
    done

    return 0
}

#
# Scan a single file for malware using VirusTotal.
#
# Input parameters:
#  - [1] : VirusTotal API key.
#  - [2] : Path and name of the file to be scanned.
#
# Return values:
#  - 0 : Scan was successful.
#  - 1 : Scan report is queued, i.e., in progress.
#  - 2 : Scan failed.
#  - 3 : Match found, abort scan due to -s|--stop-on-match.
#
function scanFile {

    API_KEY=$1
    FILE=$2

    # Wait until the analysis of a previously uploaded file has been completed.
    checkUploadedAnalysis "$API_KEY"
    RC_CODE=$?
    if [[ $RC_CODE -ne 0 ]]
    then
        return $RC_CODE # Scan report queued (1) or scan failed (2)
    fi

    # Search for existing VT scan report.
    CHECKSUM=$(sha256sum "$FILE" | sed 's/ .*$//g')
    
    logMessage 2 "${BLUE}[ SCAN ]${NC} Verifying whether a VirusTotal scan report exists: ${BLUE}$VT_URL/$CHECKSUM${NC}"
    
    VT_SCAN_RESPONSE=$(curl -s --request GET \
        --url "$VT_URL/$CHECKSUM" \
        --header @- <<<"x-apikey: $API_KEY")
    RC_CODE=$?
    
    if [ $RC_CODE != 0 ]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Request failed, error code $RC_CODE.${NC}"
        logMessage 1 "${BLUE}[ SCAN ]${NC} Response: ${MAGENTA}$VT_SCAN_RESPONSE${NC}"
        ((FAILED_CNTR++))
        return 2 # Scan failed
    fi
    
    logMessage 2 "${BLUE}[ SCAN ]${NC} Response: ${MAGENTA}$VT_SCAN_RESPONSE${NC}"
    
    if [[ $(echo "$VT_SCAN_RESPONSE" | grep -F -c "\"NotFoundError\"") != 0 ]] # File was not uploaded to VT yet.
    then
        
        if [[ -n "$UPLOADED_ANALYSIS_ID" ]]
        then
            logMessage 2 "${BLUE}[ SCAN ]${NC} File was uploaded already, but its report is not available yet."
            return 1 # Scan report queued
        fi

        logMessage 2 "${BLUE}[ SCAN ]${NC} File was not uploaded to VirusTotal yet."

        uploadFile "$API_KEY" "$FILE"
        RC_CODE=$?

        if [[ $RC_CODE == 0 ]]
        then
            return 1 # Scan report queued
        else
            return 2 # Scan failed
        fi

    elif [[ $(echo "$VT_SCAN_RESPONSE" | grep -F -c "\"last_analysis_stats\"") != 0 ]] # Scan report is available
    then

        logMessage 2 "${BLUE}[ SCAN ]${NC} Scan report is available."
    
        # Extract the relevant numbers from the engine statistics of the report.
        if ! readAnalysisStats "$VT_SCAN_RESPONSE"
        then
            logMessage 1 "${BLUE}[ SCAN ]${NC} ${RED}Report has no valid analysis statistics, skipping file.${NC}"
            ((FAILED_CNTR++))
            return 2 # Scan failed
        fi
        FULL_HITS=$((MALICIOUS_HITS + SUSPICIOUS_HITS + UNDETECTED_HITS + HARMLESS_HITS))
        
        logMessage 1 "${BLUE}[ SCAN ]${NC} Scan result: ${RED}$MALICIOUS_HITS${NC} malicious marks, ${YELLOW}$SUSPICIOUS_HITS${NC} suspicious marks, ${BLUE}$UNDETECTED_HITS${NC} undetected marks, ${GREEN}$HARMLESS_HITS${NC} harmless marks"
        
        OVERALL_RESULT="unspecified"
        if [[ $MALICIOUS_HITS -gt 0 ]]
        then
            OVERALL_RESULT="malicious"
            ((MALICIOUS_FILES_CNTR++))
            MALICIOUS_HITS_PERCENTAGE=$(calcPercentage "$MALICIOUS_HITS" "$FULL_HITS")
            MALICIOUS_CERTAINTY=$(getMalwareCertaintyLevel "$MALICIOUS_HITS_PERCENTAGE")
            MALICIOUS_FILES+=("$FILE (certainty: $MALICIOUS_HITS_PERCENTAGE% -> $MALICIOUS_HITS/$FULL_HITS [$MALICIOUS_CERTAINTY])")
        elif [[ $SUSPICIOUS_HITS -gt 0 ]]
        then
            OVERALL_RESULT="suspicious"
            ((SUSPICIOUS_FILES_CNTR++))
            SUSPICIOUS_HITS_PERCENTAGE=$(calcPercentage "$SUSPICIOUS_HITS" "$FULL_HITS")
            SUSPICIOUS_CERTAINTY=$(getMalwareCertaintyLevel "$SUSPICIOUS_HITS_PERCENTAGE")
            SUSPICIOUS_FILES+=("$FILE (certainty: $SUSPICIOUS_HITS_PERCENTAGE% -> $SUSPICIOUS_HITS/$FULL_HITS [$SUSPICIOUS_CERTAINTY])")
        elif [[ $UNDETECTED_HITS -gt 0 ]]
        then
            OVERALL_RESULT="undetected"
            ((UNDETECTED_FILES_CNTR++))
        elif [[ $HARMLESS_HITS -gt 0 ]]
        then
            OVERALL_RESULT="harmless"
            ((HARMLESS_FILES_CNTR++))
        fi
        
        logMessage 0 "\"$OVERALL_RESULT\"|$MALICIOUS_HITS|$SUSPICIOUS_HITS|$UNDETECTED_HITS|$HARMLESS_HITS|\"$FILE\""
        
        if [[ "$P_STOP_ON_MATCH" == "Y" && ("$MALICIOUS_HITS" != 0 || "$SUSPICIOUS_HITS" != 0) ]]
        then
            return 3; # Abort scan due to -s|--stop-on-match
        fi
        
        return 0 # Scan successful
    
    elif [[ $(echo "$VT_SCAN_RESPONSE" | grep -E -c "(QuotaExceededError|429 Too Many Requests)") != 0 ]]
    then
    
        exitOnQuotaExceeded
    
    else

        logMessage 1 "${BLUE}[ SCAN ]${NC} ${YELLOW}Unknown scan status, skipping file. For more information on the cause, rescan it using the -vv|--ultraverbose option.${NC}"
        ((SKIPPED_CNTR++))
        return 2 # Scan failed
    fi
}

####################################################################################################
# Main code
####################################################################################################

#
# Create all files (e.g. the log file) readable and writable for the owner only.
#
umask 077

#
# Verify that all required external commands are available.
#
if ! command -v jq >/dev/null 2>&1
then
    echo -e "${RED}Required command \"jq\" was not found. Please install it first (e.g. \"sudo apt install jq\").${NC}"
    exit 1
fi

#
# Load and validate VirusTotal web API key
#
if [ "$P_API_KEY_FILE" == "" ]
then
    echo -e "${RED}No API key file was specified, please use option -a | --apikey.${NC}"
    exit 1
fi

if [ ! -e "$P_API_KEY_FILE" ]
then
    echo -e "${RED}API key file does not exist:${NC} $P_API_KEY_FILE"
    exit 1
fi

logMessage 2 "${BLUE}[ INIT ]${NC} Reading API key from file: ${BLUE}$P_API_KEY_FILE${NC}"

VT_API_KEY=$(grep -E -m 1 "[a-z0-9]+" "$P_API_KEY_FILE")
VT_API_KEY=${VT_API_KEY//[[:space:]]/}
if [ "$VT_API_KEY" == "" ]
then
    echo -e "${RED}No valid API key found in file:${NC} $P_API_KEY_FILE"
    exit 1
fi

logMessage 2 "${BLUE}[ INIT ]${NC} VirusTotal API key loaded."

#
# Resolve and locate all files for scanning based on the specified paths.
#
for TARGET_PATH in "${P_PATHS[@]}"
do
    while IFS= read -r FILE
    do
        P_FILES+=("$FILE")
    done < <(find "$TARGET_PATH" -maxdepth $P_MAXDEPTH -type f 2>/dev/null)
done

if [[ "${#P_FILES[@]}" == 0 ]]
then
    logMessage 1 "${RED}No files found for scanning.${NC}"
    exit 0
fi

#
# Scan files for malware.
#
START_TIME=$(date +%s)

logMessage 2 "${BLUE}[ INIT ]${NC} VirusTotal URL: ${BLUE}$VT_URL${NC}"

NUM_FILES=${#P_FILES[@]}
for FILE in "${P_FILES[@]}"
do

    ((PROCESSED_PATHS_CNTR++))
    
    GRACE_ATTEMPT_CNTR=0
    UPLOADED_ANALYSIS_ID=""
    ANALYSIS_COMPLETED="N"
    
    logMessage 1 "${BLUE}[ SCAN ]${NC} ${BOLD}Scanning #$PROCESSED_PATHS_CNTR${NC}: ${BLUE}$FILE${NC}"

    # Skip all paths that do not exist.
    if [[ (! -e "$FILE") || (-d "$FILE") ]]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${YELLOW}Skipping, path does not exist or is not a file.${NC}"
        continue
    fi

    # Scan file.
    ((SCANNED_FILES_CNTR++))

    ABORT_SCAN="N"
    while :
    do
    
        scanFile "$VT_API_KEY" "$FILE"
        RC_CODE=$?
        
        if [[ $RC_CODE -eq 1 ]]
        then
        
            if [[ $GRACE_ATTEMPT_CNTR -lt $P_GRACE_ATTEMPTS ]]
            then
                ((GRACE_ATTEMPT_CNTR++))
                logMessage 1 "${BLUE}[ WAIT ]${NC} Gracefully waiting $P_GRACE_DELAY seconds for VirusTotal report (attempt $GRACE_ATTEMPT_CNTR of $P_GRACE_ATTEMPTS)..."
                sleep $P_GRACE_DELAY
            else
                if [[ $P_GRACE_ATTEMPTS -gt 0 ]]
                then
                    logMessage 1 "${BLUE}[ SCAN ]${NC} ${YELLOW}All grace attempts failed, VirusTotal report is still not available, therefore skipping file.${NC}"
                fi
                ((SKIPPED_CNTR++))
                break
            fi      
        elif [[ $RC_CODE -eq 3 ]]
        then
            ABORT_SCAN="Y"
            break
        else
            break
        fi
        
    done

    # Abort scan due to -s|--stop-on-match
    if [[ "$ABORT_SCAN" == "Y" ]]
    then
        logMessage 1 "${BLUE}[ SCAN ]${NC} ${YELLOW}Abort scan on first match...${NC}"
        break
    fi
    
    # Take a break before the next scan if throttling was configured.
    if [[ $P_SCAN_THROTTLE_DELAY -gt 0 && "$SCANNED_FILES_CNTR" != "$NUM_FILES" ]]
    then
        logMessage 1 "${BLUE}[ WAIT ]${NC} Throttling scan speed, waiting $P_SCAN_THROTTLE_DELAY second(s)..."
        sleep $P_SCAN_THROTTLE_DELAY
    fi

done

END_TIME=$(date +%s)
TIME_DIFF=$((END_TIME - START_TIME))

#
# Print results.
#
logMessage 1 "${BLUE}[STATUS]${NC} ${BOLD}$PROCESSED_PATHS_CNTR path(s) processed, $SCANNED_FILES_CNTR file(s) scanned, duration $(date -u -d "@$TIME_DIFF" +%H:%M:%S)${NC}: ${RED}$MALICIOUS_FILES_CNTR${NC} malicious, ${YELLOW}$SUSPICIOUS_FILES_CNTR${NC} suspicious, ${BLUE}$UNDETECTED_FILES_CNTR${NC} undetected, ${GREEN}$HARMLESS_FILES_CNTR${NC} harmless, ${GREY}$SKIPPED_CNTR${NC} skipped, ${MAGENTA}$FAILED_CNTR${NC} failed"

if [[ $MALICIOUS_FILES_CNTR -gt 0 ]]
then
    logMessage 1 "${BLUE}[RESULT]${NC} ${ICON_SKULL} ${RED}${MALICIOUS_FILES_CNTR} malicious file(s) detected:${NC}"
    for MALICIOUS_FILE in "${MALICIOUS_FILES[@]}"
    do
        logMessage 1 "${BLUE}[RESULT]${NC}      ${RED}$MALICIOUS_FILE${NC}"
    done
fi
if [[ $SUSPICIOUS_FILES_CNTR -gt 0 ]]
then
    logMessage 1 "${BLUE}[RESULT]${NC} ${ICON_WARNING} ${YELLOW}${SUSPICIOUS_FILES_CNTR} suspicious file(s) detected:${NC}"
    for SUSPICIOUS_FILE in "${SUSPICIOUS_FILES[@]}"
    do
        logMessage 1 "${BLUE}[RESULT]${NC}      ${YELLOW}$SUSPICIOUS_FILE${NC}"
    done
fi
if [[ "$MALICIOUS_FILES_CNTR" == 0 && "$SUSPICIOUS_FILES_CNTR" == 0 ]]
then
    logMessage 1 "${BLUE}[RESULT]${NC} ${ICON_OKAY} ${GREEN}No malicious or suspicious files detected.${NC}"
fi
