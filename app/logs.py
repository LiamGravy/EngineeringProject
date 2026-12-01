import logging
from logging.handlers import TimedRotatingFileHandler
from flask import request, has_request_context


#Path to log file
LOG_FILE = "/app/logs/flask_app.log"
#Set how long logs files are kept for
LOG_RETENTION = 30

#Set the log formats
LOG_FORMAT = 'Time: %(asctime)s Z| Level: %(levelname)s | IP: %(ip)s | Message:  %(message)s'
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'

#Handles IP address logging
def add_ip(record):
    #Adds the IP address of the request to the log record if it exists, otherwise sets it to "-"
    record.ip = request.remote_addr if has_request_context() else "-"
    return True

#Create log file each day and manage deletion of old ones
file_handler = TimedRotatingFileHandler(
    LOG_FILE,
    when= 'midnight',
    backupCount = LOG_RETENTION,
    encoding = 'utf-8',
    utc = True
)

#Print logs to docker logs as well
docker_logging = logging.StreamHandler()

#Create an array so logs can be printed at the same time
log_locations = [file_handler, docker_logging]

#Add the IP address filter to each log location
for location in log_locations:
    location.addFilter(add_ip)

#Configure the logs
logging.basicConfig(
    level=logging.INFO,
    format=LOG_FORMAT,
    datefmt=DATE_FORMAT,
    handlers=log_locations
)