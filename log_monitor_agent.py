
import csv
import os


class LogMonitoringAgent:

    def __init__(self):
        self.agent_name = "Log Monitoring Agent"

    def monitor_logs(self, file_path):

        print(f"\n[{self.agent_name}] Started")

        if not os.path.exists(file_path):
            return {
                "status": "error",
                "message": "CSV file not found.",
                "total_logs": 0,
                "failed_logins": [],
                "successful_logins": [],
                "suspicious_logs": []
            }

        failed_logins = []
        successful_logins = []
        suspicious_logs = []

        try:

            with open(
                file_path,
                mode="r",
                encoding="utf-8-sig",
                newline=""
            ) as csv_file:

                reader = csv.DictReader(csv_file)

                required_columns = {
                    "username",
                    "status"
                }

                if not reader.fieldnames or not required_columns.issubset(
                    set(reader.fieldnames)
                ):
                    return {
                        "status": "error",
                        "message": "CSV must contain username and status columns.",
                        "total_logs": 0,
                        "failed_logins": [],
                        "successful_logins": [],
                        "suspicious_logs": []
                    }

                total_logs = 0

                for row in reader:

                    total_logs += 1

                    status = row.get("status", "").strip().lower()

                    if status in ["failed", "failure", "denied"]:
                        failed_logins.append(row)

                    elif status in ["success", "successful", "accepted"]:
                        successful_logins.append(row)

                    else:
                        suspicious_logs.append({
                            "record": row,
                            "reason": "Unknown login status"
                        })

            print(f"[{self.agent_name}] Completed")
            
            return {
                "status": "success",
                "message": "Log monitoring completed.",
                "total_logs": total_logs,
                "failed_logins": failed_logins,
                "successful_logins": successful_logins,
                "suspicious_logs": suspicious_logs
            }

        except (OSError, csv.Error) as error:

            return {
                "status": "error",
                "message": str(error),
                "total_logs": 0,
                "failed_logins": [],
                "successful_logins": [],
                "suspicious_logs": []
            }
