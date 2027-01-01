# This source file is microsoftazuresql_connector.py.
#
# Copyright (c) 2019-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#
#
import binascii
import csv
import datetime
import json
import os
import struct
import sys
import tempfile

import phantom.app as phantom
import pymssql
import requests
from dateutil.tz import tzoffset
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

import microsoftazuresql_consts as consts


class RetVal(tuple):
    def __new__(cls, val1, val2=None):
        return tuple.__new__(RetVal, (val1, val2))


class MicrosoftAzureSqlConnector(BaseConnector):
    def __init__(self):
        # Call the BaseConnectors init first
        super().__init__()
        self.host = None
        self.database = None
        self._cursor = None
        self._freetds_conf_path = None
        self._ca_certificate_path = None
        self._previous_freetds_conf = os.environ.get("FREETDSCONF")

    def _initialize_error(self, msg, exception=None):
        if self.get_action_identifier() == "test_connectivity":
            self.save_progress(msg)
            if exception:
                self.save_progress(str(exception))
            self.save_progress("Test Connectivity Failed")
            self.set_status(phantom.APP_ERROR)
        else:
            self.set_status(phantom.APP_ERROR, msg, exception)
        return phantom.APP_ERROR

    def _dump_error_log(self, error, message="Exception occurred."):
        self.error_print(message, dump_object=error)

    def _get_error_message_from_exception(self, e):
        """This method is used to get appropriate error message from the exception.
        :param e: Exception object
        :return: error message
        """

        error_code = None
        error_message = consts.MSAZURESQL_ERROR_MESSAGE_UNAVAILABLE
        self._dump_error_log(e)
        try:
            if hasattr(e, "args"):
                if len(e.args) > 1:
                    error_code = e.args[0]
                    error_message = e.args[1]
                elif len(e.args) == 1:
                    error_message = e.args[0]
        except Exception as ex:
            self._dump_error_log(ex, "Error occurred while fetching exception information")

        if not error_code:
            error_text = f"Error Message: {error_message}"
        else:
            error_text = f"Error Code: {error_code}. Error Message: {error_message}"

        return error_text

    def _bytes_to_date(self, binary_str):
        unpacked = struct.unpack("QIhH", binary_str)
        date_fields = []
        for tup in unpacked:
            date_fields.append(tup)

        days = date_fields[1]
        microseconds = date_fields[0] / 10 if date_fields[0] else 0

        timezone = date_fields[2]
        time_zone = tzoffset("ANY", timezone * 60)
        date = datetime.datetime(*[1900, 1, 1, 0, 0, 0], tzinfo=time_zone)
        time_date = datetime.timedelta(days=days, minutes=date_fields[2], microseconds=microseconds)
        date += time_date
        return date

    def _get_query_results(self, action_result):
        try:
            results = []
            columns = self._cursor.description
            if columns:
                for value in self._cursor.fetchall():
                    column_dict = {}
                    for index, column in enumerate(value):
                        if columns[index][1] == 2 and column and isinstance(column, bytes):
                            try:
                                date_from_byte = self._bytes_to_date(column)
                                column = str(date_from_byte)
                            except BaseException:
                                column = f"0x{binascii.hexlify(column).decode().upper()}"
                        column_dict[columns[index][0]] = column
                    results.append(column_dict)
            else:
                return RetVal(phantom.APP_SUCCESS)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return RetVal(
                action_result.set_status(
                    phantom.APP_ERROR,
                    f"Unable to retrieve results from query, Error: {error_message}",
                    None,
                )
            )
        return RetVal(phantom.APP_SUCCESS, results)

    def _check_for_valid_schema(self, action_result, schema):
        format_vars = (schema,)
        query = "SELECT * FROM sys.schemas WHERE name = %s;"
        try:
            self._cursor.execute(query, format_vars)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"Error searching for schema, Error: {error_message}"
            )

        results = self._cursor.fetchall()
        if len(results) == 0:
            return action_result.set_status(
                phantom.APP_ERROR, "The specified schema could not be found"
            )

        return phantom.APP_SUCCESS

    def _check_for_valid_table(self, action_result, table, check_single=False):
        # check_single will ensure there is only one table with this name
        # If more are found, it will throw an error saying a schema is required
        format_vars = (table,)
        query = "SELECT * FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = %s;"
        try:
            self._cursor.execute(query, format_vars)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"Error searching for table, Error: {error_message}"
            )

        results = self._cursor.fetchall()
        if len(results) == 0:
            return action_result.set_status(
                phantom.APP_ERROR, "The specified table could not be found"
            )
        elif check_single and len(results) > 1:  # There is more than 1 table
            return action_result.set_status(
                phantom.APP_ERROR,
                "More than 1 table has that name. Please specify a table schema to distinguish the table",
            )

        return phantom.APP_SUCCESS

    def _handle_test_connectivity(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        query = "SELECT @@version;"
        try:
            self._cursor.execute(query)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            self.save_progress("Test Connectivity Failed")
            return action_result.set_status(phantom.APP_ERROR, f"Error: {error_message}")

        for row in self._cursor:
            self.save_progress(f"{row[0]}")

        self.save_progress("Test Connectivity Passed")
        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_list_tables(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        table_schema = param.get("table_schema")
        dbname = self.database

        query = (
            "SELECT * FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = %s AND TABLE_CATALOG = %s"
        )

        if table_schema:
            if phantom.is_fail(self._check_for_valid_schema(action_result, table_schema)):
                return phantom.APP_ERROR
            query += " AND TABLE_SCHEMA = %s"
            format_vars = ("BASE TABLE", dbname, table_schema)
        else:
            format_vars = ("BASE TABLE", dbname)
        try:
            self._cursor.execute(query, format_vars)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"Error listing tables, Error: {error_message}"
            )

        ret_val, results = self._get_query_results(action_result)
        if phantom.is_fail(ret_val):
            return ret_val

        if not isinstance(results, list):
            results = []

        for row in results:
            action_result.add_data(row)

        summary = action_result.update_summary({})
        summary["num_tables"] = len(results)

        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_list_columns(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        table_name = param.get("table_name")
        table_schema = param.get("table_schema")
        dbname = self.database

        if phantom.is_fail(
            self._check_for_valid_table(action_result, table_name, not bool(table_schema))
        ):
            return phantom.APP_ERROR

        query = (
            "SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = %s AND TABLE_CATALOG = %s"
        )

        if table_schema:
            if phantom.is_fail(self._check_for_valid_schema(action_result, table_schema)):
                return phantom.APP_ERROR
            query += " AND TABLE_SCHEMA = %s"
            format_vars = (table_name, dbname, table_schema)
        else:
            format_vars = (table_name, dbname)

        try:
            self._cursor.execute(query, format_vars)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"Error listing columns, Error: {error_message}"
            )

        ret_val, results = self._get_query_results(action_result)
        if phantom.is_fail(ret_val):
            return ret_val

        if not isinstance(results, list):
            results = []

        for row in results:
            action_result.add_data(row)

        summary = action_result.update_summary({})
        summary["num_columns"] = len(results)

        return action_result.set_status(phantom.APP_SUCCESS)

    def _get_format_vars(self, param):
        format_vars = param.get("format_vars", [])
        if format_vars:
            format_vars = tuple(
                next(
                    csv.reader([format_vars], quotechar='"', skipinitialspace=True, escapechar="\\")
                )
            )
        return format_vars

    def _handle_run_query(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        query = param["query"]
        format_vars = self._get_format_vars(param)
        try:
            self._cursor.execute(query, format_vars)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"Error running query, Error: {error_message}"
            )

        ret_val, results = self._get_query_results(action_result)
        if phantom.is_fail(ret_val):
            return ret_val

        summary = action_result.update_summary({})
        if isinstance(results, list):
            summary["num_rows"] = len(results)
        else:
            results = [{"Status": consts.MSAZURESQL_SUCCESS_MESSAGE}]
            summary["num_rows"] = 0

        if not param.get("no_commit", False):
            try:
                self._connection.commit()
            except Exception as e:
                error_message = self._get_error_message_from_exception(e)
                return action_result.set_status(
                    phantom.APP_ERROR, f"unable to commit changes, Error: {error_message}"
                )

        for row in results:
            action_result.add_data({key: str(value) for key, value in row.items()})

        return action_result.set_status(phantom.APP_SUCCESS)

    def handle_action(self, param):
        ret_val = phantom.APP_SUCCESS

        # Get the action that we are supposed to execute for this App Run
        action_id = self.get_action_identifier()

        self.debug_print("action_id", self.get_action_identifier())

        if action_id == "test_connectivity":
            ret_val = self._handle_test_connectivity(param)

        if action_id == "list_tables":
            ret_val = self._handle_list_tables(param)

        if action_id == "list_columns":
            ret_val = self._handle_list_columns(param)

        if action_id == "run_query":
            ret_val = self._handle_run_query(param)

        return ret_val

    def _configure_freetds(self, verify_server_cert, ca_certificate=None):
        lines = ["[global]", "encryption = require"]

        if verify_server_cert:
            ca_file = "system"
            if ca_certificate:
                ca_file_obj = tempfile.NamedTemporaryFile(
                    mode="w", prefix="azure_sql_ca_", suffix=".pem", delete=False
                )
                self._ca_certificate_path = ca_file_obj.name
                try:
                    ca_file_obj.write(ca_certificate)
                    ca_file_obj.flush()
                finally:
                    ca_file_obj.close()
                ca_file = self._ca_certificate_path

            lines.extend([f"ca file = {ca_file}", "check certificate hostname = yes"])
        else:
            self.save_progress(
                "Warning: TLS server certificate validation is disabled for this asset"
            )

        conf_file = tempfile.NamedTemporaryFile(
            mode="w", prefix="azure_sql_freetds_", suffix=".conf", delete=False
        )
        self._freetds_conf_path = conf_file.name
        try:
            conf_file.write("\n".join(lines) + "\n")
            conf_file.flush()
        finally:
            conf_file.close()

        os.environ["FREETDSCONF"] = self._freetds_conf_path

    def _connect_sql(self):
        config = self.get_config()
        username = config["username"]
        password = config["password"]
        host = config["host"]
        database = config["database"]
        verify_server_cert = config.get("verify_server_cert", True)
        ca_certificate = config.get("ca_certificate")
        try:
            self._configure_freetds(verify_server_cert, ca_certificate)
            self._connection = pymssql.connect(  # pylint: disable=no-member
                server=host,
                user=username,
                password=password,
                database=database,
                port=consts.MSAZURESQL_PORT,
            )
            self._cursor = self._connection.cursor()
        except Exception as e:
            return self._initialize_error("Error occurred while authenticating with database", e)

        # check for the connection to the host
        if self._cursor is None:
            return self._initialize_error(f"Error connecting to host: {host}")

        self.database = database
        self.host = host
        self.save_progress("Database connection established")
        return phantom.APP_SUCCESS

    def initialize(self):
        # establish connection
        if phantom.is_fail(self._connect_sql()):
            return self.get_status()
        return phantom.APP_SUCCESS

    def finalize(self):
        for temp_path in (self._freetds_conf_path, self._ca_certificate_path):
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    self.debug_print(
                        f"Error deleting temporary TLS configuration file: {temp_path}"
                    )

        if self._previous_freetds_conf is None:
            os.environ.pop("FREETDSCONF", None)
        else:
            os.environ["FREETDSCONF"] = self._previous_freetds_conf
        return phantom.APP_SUCCESS


if __name__ == "__main__":
    import argparse

    import pudb

    pudb.set_trace()

    argparser = argparse.ArgumentParser()

    argparser.add_argument("input_test_json", help="Input Test JSON file")
    argparser.add_argument("-u", "--username", help="username", required=False)
    argparser.add_argument("-p", "--password", help="password", required=False)
    argparser.add_argument(
        "-v", "--verify", action="store_true", help="verify", required=False, default=False
    )

    args = argparser.parse_args()
    session_id = None

    username = args.username
    password = args.password
    verify = args.verify

    if username is not None and password is None:
        # User specified a username but not a password, so ask
        import getpass

        password = getpass.getpass("Password: ")

    if username and password:
        login_url = BaseConnector._get_phantom_base_url() + "login"
        try:
            print("Accessing the Login page")
            r = requests.get(login_url, verify=verify, timeout=consts.DEFAULT_TIMEOUT)
            csrftoken = r.cookies["csrftoken"]

            data = dict()
            data["username"] = username
            data["password"] = password
            data["csrfmiddlewaretoken"] = csrftoken

            headers = dict()
            headers["Cookie"] = "csrftoken=" + csrftoken
            headers["Referer"] = login_url

            print("Logging into Platform to get the session id")
            r2 = requests.post(
                login_url, verify=verify, data=data, headers=headers, timeout=consts.DEFAULT_TIMEOUT
            )
            session_id = r2.cookies["sessionid"]
        except Exception as e:
            print(f"Unable to get session id from the platfrom. Error: {e}")
            sys.exit(1)

    with open(args.input_test_json) as f:
        in_json = f.read()
        in_json = json.loads(in_json)
        print(json.dumps(in_json, indent=4))

        connector = MicrosoftAzureSqlConnector()
        connector.print_progress_message = True

        if session_id is not None:
            in_json["user_session_token"] = session_id
            connector._set_csrf_info(csrftoken, headers["Referer"])

        ret_val = connector._handle_action(json.dumps(in_json), None)
        print(json.dumps(json.loads(ret_val), indent=4))

    sys.exit(0)
