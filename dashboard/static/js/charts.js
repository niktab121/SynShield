// SynShield — Modern Chart Configuration

Chart.defaults.color = '#71717a';
Chart.defaults.font.family = "'Inter', 'system-ui', sans-serif";
Chart.defaults.font.size = 11;
Chart.defaults.font.weight = 500;

function number_format(number, decimals, dec_point, thousands_sep) {
  number = (number + '').replace(',', '').replace(' ', '');
  var n = !isFinite(+number) ? 0 : +number,
    prec = !isFinite(+decimals) ? 0 : Math.abs(decimals),
    sep = (typeof thousands_sep === 'undefined') ? ',' : thousands_sep,
    dec = (typeof dec_point === 'undefined') ? '.' : dec_point,
    s = '';
  var toFixedFix = function(n, prec) {
    var k = Math.pow(10, prec);
    return '' + Math.round(n * k) / k;
  };
  s = (prec ? toFixedFix(n, prec) : '' + Math.round(n)).split('.');
  if (s[0].length > 3) {
    s[0] = s[0].replace(/\B(?=(?:\d{3})+(?!\d))/g, sep);
  }
  if ((s[1] || '').length < prec) {
    s[1] = s[1] || '';
    s[1] += new Array(prec - s[1].length + 1).join('0');
  }
  return s.join(dec);
}

var ctx = document.getElementById("myAreaChart");

// Create gradients
var synGradient = ctx.getContext('2d').createLinearGradient(0, 0, 0, 280);
synGradient.addColorStop(0, 'rgba(56, 189, 248, 0.15)');
synGradient.addColorStop(1, 'rgba(56, 189, 248, 0)');

var ackGradient = ctx.getContext('2d').createLinearGradient(0, 0, 0, 280);
ackGradient.addColorStop(0, 'rgba(74, 222, 128, 0.15)');
ackGradient.addColorStop(1, 'rgba(74, 222, 128, 0)');

var myLineChart = new Chart(ctx, {
  type: 'line',
  data: {
    labels: [],
    datasets: [{
      label: "SYN",
      tension: 0.4,
      backgroundColor: synGradient,
      borderColor: '#38bdf8',
      borderWidth: 2,
      pointRadius: 0,
      pointHoverRadius: 5,
      pointHoverBackgroundColor: '#38bdf8',
      pointHoverBorderColor: '#fff',
      pointHoverBorderWidth: 2,
      pointHitRadius: 20,
      fill: true,
      data: [],
    },
    {
      label: "ACK",
      tension: 0.4,
      backgroundColor: ackGradient,
      borderColor: '#4ade80',
      borderWidth: 2,
      pointRadius: 0,
      pointHoverRadius: 5,
      pointHoverBackgroundColor: '#4ade80',
      pointHoverBorderColor: '#fff',
      pointHoverBorderWidth: 2,
      pointHitRadius: 20,
      fill: true,
      data: [],
    }],
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    interaction: {
      mode: 'index',
      intersect: false,
    },
    layout: {
      padding: { left: 0, right: 0, top: 8, bottom: 0 }
    },
    scales: {
      x: {
        grid: {
          display: false,
        },
        border: {
          display: false,
        },
        ticks: {
          maxTicksLimit: 7,
          font: { size: 10, family: "'JetBrains Mono', monospace" },
          color: '#52525b',
        }
      },
      y: {
        beginAtZero: true,
        grid: {
          color: 'rgba(255,255,255,0.04)',
          drawBorder: false,
        },
        border: {
          display: false,
        },
        ticks: {
          maxTicksLimit: 5,
          padding: 12,
          font: { size: 10, family: "'JetBrains Mono', monospace" },
          color: '#52525b',
          callback: function(value) {
            return number_format(value);
          }
        }
      },
    },
    plugins: {
      legend: {
        display: true,
        position: 'top',
        align: 'end',
        labels: {
          boxWidth: 8,
          boxHeight: 8,
          usePointStyle: true,
          pointStyle: 'circle',
          padding: 16,
          font: { size: 11, weight: 600 },
          color: '#a1a1aa',
        }
      },
      tooltip: {
        backgroundColor: '#18181b',
        bodyColor: '#fafafa',
        titleColor: '#a1a1aa',
        titleFont: { size: 11, weight: 500 },
        bodyFont: { size: 12, weight: 600, family: "'JetBrains Mono', monospace" },
        borderColor: 'rgba(255,255,255,0.08)',
        borderWidth: 1,
        cornerRadius: 8,
        padding: { top: 10, bottom: 10, left: 14, right: 14 },
        displayColors: true,
        boxWidth: 8,
        boxHeight: 8,
        usePointStyle: true,
        callbacks: {
          label: function(context) {
            return ' ' + context.dataset.label + ':  ' + number_format(context.parsed.y);
          }
        }
      }
    }
  }
});

function updateChart() {
    fetch('/api/stats/realtime')
        .then(response => response.json())
        .then(data => {
            myLineChart.data.labels = data.labels;
            myLineChart.data.datasets[0].data = data.syn_counts;
            myLineChart.data.datasets[1].data = data.ack_counts;
            myLineChart.update('none');
        })
        .catch(error => console.error('Chart update error:', error));
}

setInterval(updateChart, 2000);
updateChart();
