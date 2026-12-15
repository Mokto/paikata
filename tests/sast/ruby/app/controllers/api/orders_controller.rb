module Api
  class OrdersController < ActionController::API
    def index
      # ruleid: ruby-sql-injection
      orders = Order.where "reference LIKE '%#{params.fetch(:q)}%'"
      # ruleid: ruby-sql-injection
      orders = Order.having("SUM(total) > #{order_params[:minimum]}")
      # ok: ruby-sql-injection
      orders = Order.where("reference LIKE ?", "%#{Order.sanitize_sql_like(params[:q])}%")
      # ok: ruby-sql-injection
      orders = Order.where(status: params[:status]).order(created_at: :desc)
      render json: orders
    end

    def ship
      host = request.query_parameters["carrier"]
      # ruleid: ruby-command-injection
      Kernel.system("ping -c 1 #{host}")
      # ruleid: ruby-command-injection
      pid = spawn({ "LANG" => "C" }, "traceroute #{host}")
      # ok: ruby-command-injection
      pid = spawn({ "LANG" => "C" }, "traceroute", host)
      head :accepted
    end

    def label
      # ruleid: ruby-path-traversal
      send_file("/srv/labels/#{params.dig(:order, :label)}", disposition: "inline")
    end

    private

    def order_params
      params.require(:order).permit(:minimum, :status)
    end
  end
end

class Order < ApplicationRecord
  # ruleid: ruby-sql-injection
  scope :by_reference, ->(ref) { where("reference = '#{ref}'") }
  # ok: ruby-sql-injection
  scope :by_status, ->(status) { where(status: status) }
end
