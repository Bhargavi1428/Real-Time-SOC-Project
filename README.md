\# Real-Time Security Operations Center (SOC) Project



\## Overview

This project demonstrates a Security Operations Center (SOC) monitoring and investigation workflow using Elasticsearch, Python and Streamlit.



It brings together security event monitoring, suspicious activity detection, investigation views and a simulated multi-stage attack timeline.



\## Technologies Used

\- Python

\- Streamlit

\- Elasticsearch 8.17.0

\- Docker

\- Pandas

\- Plotly



\## Main Features

\- Security event monitoring

\- Failed login activity review

\- Suspicious PowerShell activity monitoring

\- DNS activity monitoring

\- Event filtering and investigation

\- Simulated APT attack timeline

\- Dashboard visualizations



\## Internship Task Integration

1\. Hawk Eye: Network forensics learning and investigation findings.

2\. SIEM: Custom security event detection and correlation.

3\. Red Team: Attack simulation concepts and findings.

4\. Blue Team: Defensive monitoring and response concepts.

5\. SIEM Dashboard: Security event visualization.

6\. Multi-Stage APT Simulation: Simulated attack stages and event timeline.



\## Data and Limitations

The dashboard reads events from local Elasticsearch indices:

\- `security-logs`

\- `apt-lab-events`



The APT events are simulated for educational demonstration. This project does not claim to collect live attacks or production network traffic.



\## Run Locally



1\. Install Python and Docker Desktop.

2\. Start the Elasticsearch service.

3\. Create and activate a Python virtual environment.

4\. Install dependencies:



&#x20;  `pip install -r requirements.txt`



5\. Run the dashboard:



&#x20;  `python -m streamlit run app/main.py`



6\. Open `http://localhost:8501` in your browser.



\## Project Structure



\- `app/` - Streamlit dashboard

\- `data/` - Demo data

\- `reports/` - Project documentation

\- `screenshots/` - Dashboard and task evidence

\- `internship-tasks/` - Internship task materials

\- `requirements.txt` - Python dependencies



\## Note

This project is an educational SOC demonstration and is not intended to replace a production SIEM platform.

