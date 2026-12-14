import sys
from PyQt6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QPushButton,
    QLabel,
)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("CCTV Assessment Toolkit")
        self.resize(1200, 800)

        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout()

        title = QLabel("CCTV / VMS Security Assessment Toolkit")
        layout.addWidget(title)

        layout.addWidget(QPushButton("Run Recon"))
        layout.addWidget(QPushButton("Match CVEs"))
        layout.addWidget(QPushButton("Credential Audit"))

        central.setLayout(layout)

app = QApplication(sys.argv)

window = MainWindow()
window.show()

sys.exit(app.exec())