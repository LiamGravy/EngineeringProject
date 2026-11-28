import logging

#Configure the logger 
logging.basicConfig(
    #Level INFO captures all logs (INFO, WARNING, ERROR, CRITICAL)
    level=logging.INFO,

    #format specifies how the logs will look... so time, level, message 
    format='Time: %(asctime)s | Level: %(levelname)s | Message:  %(message)s',
    
    #Where the logs will be sent to so the log file and the console xD
    handlers=
        [
        logging.FileHandler("/app/logs/flask_app.log"),
        logging.StreamHandler()
        ]
        )