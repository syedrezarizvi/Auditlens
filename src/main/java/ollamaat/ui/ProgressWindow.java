package ollamaat.ui;

import javax.swing.*;
import java.awt.*;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/**
 * A small, non-modal progress window for a long-running AI task (false-positive analysis / triage). It shows a
 * live, timestamped log with an indeterminate progress bar and Minimize / Close buttons.
 *
 * <p>The task itself runs on its own thread in the Engine, so this window only <em>observes</em> it: minimising
 * or closing never stops the run — it just hides the live view (progress continues in the Findings status line).
 * All mutators marshal onto the EDT, so Engine callbacks can call them directly from a worker thread.</p>
 */
@SuppressWarnings("serial")
public final class ProgressWindow extends JFrame {
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private final JTextArea log = new JTextArea(18, 76);
    private final JProgressBar bar = new JProgressBar();
    private final JLabel status = new JLabel(" ");
    private volatile boolean finished;

    public ProgressWindow(String title) {
        super(title);
        setDefaultCloseOperation(HIDE_ON_CLOSE); // the X hides the window; it never cancels the run
        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        bar.setIndeterminate(true);
        status.setBorder(BorderFactory.createEmptyBorder(4, 2, 4, 2));

        JButton minimize = new JButton("Minimize");
        minimize.setToolTipText("Hide to the taskbar; the analysis keeps running.");
        minimize.addActionListener(e -> setState(Frame.ICONIFIED));
        JButton close = new JButton("Close");
        close.setToolTipText("Close this window; the analysis keeps running and progress still shows in the Findings status line.");
        close.addActionListener(e -> setVisible(false));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        buttons.add(minimize);
        buttons.add(close);

        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.add(bar, BorderLayout.CENTER);
        top.add(status, BorderLayout.SOUTH);

        JPanel root = new JPanel(new BorderLayout(6, 6));
        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        root.add(top, BorderLayout.NORTH);
        root.add(new JScrollPane(log), BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);
        setContentPane(root);
        pack();
    }

    /** Append a timestamped line to the log. */
    public void append(String line) {
        SwingUtilities.invokeLater(() -> {
            log.append("[" + LocalTime.now().format(TS) + "] " + line + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    /** Update the one-line status under the progress bar. */
    public void status(String s) { SwingUtilities.invokeLater(() -> status.setText(s)); }

    /** Mark the task done: stop the animation, fill the bar, and record the summary (idempotent). */
    public void finish(String summary) {
        SwingUtilities.invokeLater(() -> {
            if (finished) return;
            finished = true;
            bar.setIndeterminate(false);
            bar.setValue(bar.getMaximum());
            status.setText(summary);
            log.append("[" + LocalTime.now().format(TS) + "] " + summary + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    /** Show (or re-show) the window near the given parent, de-iconified and in front. */
    public void open(Component parent) {
        SwingUtilities.invokeLater(() -> {
            if (!isVisible()) setLocationRelativeTo(parent);
            setState(Frame.NORMAL);
            setVisible(true);
            toFront();
        });
    }
}
