"""Out-of-process worker for public repository assessments."""

import json
import logging
import os
import re
import signal
import subprocess
from threading import Event, Thread
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.assessment_worker import failure_report
from app.assessments import canonical_report
from app.hosted_jobs import MAX_REPORT_BYTES
from app.hosted_settings import https_url, secret_file
from app.services.github_assessment import AssessmentError, assess_github_repository, cleanup_stale_assessment_resources


log = logging.getLogger('securesphere.worker')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Worker:
    def __init__(self):
        self.origin = https_url(os.environ['SECURESPHERE_HOSTED_ORIGIN'], origin=True)
        self.token = secret_file('SECURESPHERE_WORKER_TOKEN_FILE')
        self.name = os.environ['SECURESPHERE_WORKER_NAME']
        self.image = os.environ['SECURESPHERE_ASSESSMENT_IMAGE']
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', self.name):
            raise RuntimeError('Invalid worker name.')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}', self.image):
            raise RuntimeError('Provision a registry image pinned by digest.')
        if os.environ.get('SECURESPHERE_GITHUB_TOKEN_FILE'):
            raise RuntimeError('Hosted workers accept public repositories only.')
        self.stop = Event()

    def request(self, route, payload):
        req = Request(self.origin + '/_workers/' + route, method='POST', data=canonical_report(payload),
                      headers={'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
        with build_opener(NoRedirect).open(req, timeout=15) as response:
            if response.status == 204:
                return None
            return json.loads(response.read(8192))

    def pulse(self, finished):
        while not finished.wait(15):
            if self.stop.is_set():
                return
            try:
                self.request('heartbeat', {'worker': self.name})
            except (OSError, ValueError):
                log.warning('Worker heartbeat failed.')

    def process(self, job):
        done = Event()
        heartbeat = Thread(target=self.pulse, args=(done,), daemon=True)
        heartbeat.start()
        context = {key: job[key] for key in ('repository_url', 'ref')}
        try:
            try:
                report = assess_github_repository(**context)
            except AssessmentError as error:
                report = {**failure_report(str(error)[:500]), **context}
            except Exception:
                log.exception('Assessment worker failed.')
                report = {**failure_report('The isolated scanner stopped before completing.'), **context}
            if len(canonical_report(report)) > MAX_REPORT_BYTES:
                report = {**failure_report('The report exceeded the hosted size limit.'), **context}
            route = job['assessment_id'] + '/complete'
            payload = {'lease_id': job['lease_id'], 'report': report}
            for attempt in range(4):
                try:
                    self.request(route, payload)
                    return
                except HTTPError as error:
                    if error.code in (401, 403, 409, 422):
                        log.warning('Job completion rejected with HTTP %s.', error.code)
                        return
                except (URLError, OSError, ValueError):
                    pass
                if self.stop.wait(2 ** attempt):
                    return
            log.warning('Unable to complete the job. It will become eligible for lease recovery.')
        finally:
            done.set()
            heartbeat.join(timeout=1)

    def run(self):
        subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', self.image],
                       check=True, timeout=15, stdout=subprocess.DEVNULL)
        cleanup_stale_assessment_resources()
        while not self.stop.is_set():
            try:
                job = self.request('claim', {'worker': self.name})['job']
                if job:
                    self.process(job)
                else:
                    self.stop.wait(3)
            except (OSError, ValueError, KeyError):
                log.warning('Worker could not claim an assessment.')
                self.stop.wait(10)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    instance = Worker()
    signal.signal(signal.SIGTERM, lambda *_: instance.stop.set())
    signal.signal(signal.SIGINT, lambda *_: instance.stop.set())
    instance.run()
